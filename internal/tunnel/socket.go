package tunnel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

type packet struct {
	kind int
	data []byte
}

type peer struct {
	conn   *websocket.Conn
	ip     netip.Addr
	out    chan packet
	done   chan struct{}
	missed atomic.Int32

	// Protected by Hub.mu. free is immutable after pairing. Closing done
	// publishes the final response to the sole socket writer.
	closed               bool
	final, room, session string
	route                *route
	wait                 *time.Timer
	expires, drainUntil  time.Time
	other                *peer
	link                 *bridge
	free                 chan []byte
}

func (p *peer) notify(s string) bool {
	select {
	case p.out <- packet{websocket.TextMessage, []byte(s)}:
		return true
	default:
		return false
	}
}

func (h *Hub) Serve(w http.ResponseWriter, r *http.Request, ip netip.Addr) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || !slices.Contains(websocket.Subprotocols(r), Protocol) {
		h.stats.Invalid.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	u := websocket.Upgrader{Subprotocols: []string{Protocol}, HandshakeTimeout: h.cfg.Handshake}
	conn, err := u.Upgrade(w, r, nil)
	if err != nil {
		h.stats.Invalid.Add(1)
		return
	}
	h.stats.Tunnels.Add(1)
	defer h.stats.Tunnels.Add(-1)
	defer conn.Close()
	stop := context.AfterFunc(r.Context(), func() { conn.Close() })
	defer stop()

	p := &peer{conn: conn, ip: ip, out: make(chan packet, max(16, h.slots())), done: make(chan struct{})}
	// Count client Pings even while waiting for the first control message.
	// The reader is the sole caller of the Ping handler.
	until := time.Now().Add(time.Minute)
	pings := 0
	pong := conn.PingHandler()
	conn.SetPingHandler(func(data string) error {
		if now := time.Now(); !now.Before(until) {
			until = now.Add(time.Minute)
			pings = 0
		}
		if pings >= h.cfg.PingRate {
			h.stats.Rejected.Add(1)
			return errors.New("ping limit")
		}
		pings++
		return pong(data)
	})
	conn.SetReadLimit(int64(h.cfg.ControlBytes))
	conn.SetReadDeadline(time.Now().Add(h.cfg.Handshake))
	kind, data, err := conn.ReadMessage()
	if err != nil {
		h.stats.Invalid.Add(1)
		return
	}
	var c control
	var ok bool
	if kind == websocket.TextMessage {
		c, ok = parse(data, h.cfg.RoomSeconds)
	}
	clear(data)
	if !ok {
		h.stats.Invalid.Add(1)
		h.write(p, websocket.TextMessage, []byte(invalid))
		return
	}
	conn.SetReadLimit(int64(h.cfg.FrameBytes))
	conn.SetReadDeadline(time.Time{})
	conn.SetPongHandler(func(string) error { p.missed.Store(0); return nil })
	// Release the room/route before the close acknowledgement reaches a peer.
	conn.SetCloseHandler(func(int, string) error { return nil })
	if reply := h.match(p, c); reply != "" {
		switch reply {
		case limited:
			h.stats.Rejected.Add(1)
		default:
			h.stats.Unavailable.Add(1)
		}
		h.write(p, websocket.TextMessage, []byte(reply))
		return
	}
	written := make(chan struct{})
	go func() {
		defer close(written)
		defer conn.Close()
		defer h.disconnect(p)
		h.writeLoop(p)
	}()
	h.readLoop(p)
	h.disconnect(p)
	<-written
}

func (h *Hub) write(p *peer, kind int, data []byte) bool {
	return h.writeUntil(p, packet{kind, data}, time.Now().Add(h.cfg.WriteTimeout))
}

func (h *Hub) writeUntil(p *peer, msg packet, deadline time.Time) bool {
	p.conn.SetWriteDeadline(deadline)
	if err := p.conn.WriteMessage(msg.kind, msg.data); err != nil {
		h.stats.WriteErrors.Add(1)
		return false
	}
	if msg.kind == websocket.BinaryMessage {
		h.stats.Bytes.Add(uint64(len(msg.data)))
		p.free <- msg.data[:cap(msg.data)]
	}
	return true
}

// Closing done publishes drainUntil. Only a normal peer Close permits a
// drain. One absolute deadline covers the entire queue and the final Close.
func (h *Hub) finishWrites(p *peer) {
	deadline := p.drainUntil
	if deadline.IsZero() {
		deadline = time.Now().Add(h.cfg.WriteTimeout)
		if p.final != "" {
			h.writeUntil(p, packet{websocket.TextMessage, []byte(p.final)}, deadline)
		}
	} else {
		for len(p.out) > 0 {
			if !h.writeUntil(p, <-p.out, deadline) {
				return
			}
		}
	}
	p.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), deadline)
}

func (h *Hub) writeLoop(p *peer) {
	ticker := time.NewTicker(h.cfg.PingInterval)
	defer ticker.Stop()
	for {
		var msg packet
		select {
		case <-p.done:
			h.finishWrites(p)
			return
		case <-ticker.C:
			msg.kind = websocket.PingMessage
		case msg = <-p.out:
		}
		// A packet and done can become ready together. Recheck before
		// writing so the packet participates in the same bounded drain.
		deadline := time.Now().Add(h.cfg.WriteTimeout)
		select {
		case <-p.done:
			if msg.kind != websocket.PingMessage && !p.drainUntil.IsZero() && !h.writeUntil(p, msg, p.drainUntil) {
				return
			}
			h.finishWrites(p)
			return
		default:
		}
		if msg.kind == websocket.PingMessage && p.missed.Add(1) > int32(h.cfg.MissedPongs) {
			return
		}
		if !h.writeUntil(p, msg, deadline) {
			return
		}
	}
}

// readPayload accepts only the WebSocket reader's message EOF. A transport
// failure can accompany the last bytes of a read, including a full buffer.
func readPayload(r io.Reader, buf []byte) (int, error) {
	n := 0
	var probe [1]byte
	for {
		dst := buf[n:]
		if len(dst) == 0 {
			dst = probe[:]
		}
		m, err := r.Read(dst)
		n += m
		if n > len(buf) {
			return 0, websocket.ErrReadLimit
		}
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return 0, err
		}
		if m == 0 {
			return 0, io.ErrNoProgress
		}
	}
}

// A Close can arrive between messages or while the reader is waiting for
// a continuation. Only complete messages have been queued for the drain.
func (h *Hub) endRead(p *peer, err error, inMessage bool) {
	if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway, websocket.CloseNoStatusReceived) {
		h.graceful(p)
	} else if inMessage || errors.Is(err, websocket.ErrReadLimit) {
		h.stats.Invalid.Add(1)
	}
}

func (h *Hub) readLoop(p *peer) {
	for {
		kind, r, err := p.conn.NextReader()
		if err != nil {
			h.endRead(p, err, false)
			return
		}
		h.mu.Lock()
		to := p.other
		h.mu.Unlock()
		if kind != websocket.BinaryMessage || to == nil {
			h.stats.Invalid.Add(1)
			return
		}
		var buf []byte
		select {
		case <-p.done:
			return
		case buf = <-to.free:
		}
		if buf == nil {
			buf = make([]byte, h.cfg.FrameBytes)
		}
		n, err := readPayload(r, buf)
		if err != nil {
			h.endRead(p, err, true)
			return
		}
		if !h.consume(p, int64(n)) {
			return
		}
		select {
		case <-p.done:
			return
		case to.out <- packet{websocket.BinaryMessage, buf[:n]}:
		}
	}
}
