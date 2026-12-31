package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/limits"
	"github.com/Calcium-Ion/astrlink-relay/internal/metrics"
)

// Use the actual HTTP upgrade and WebSocket codec over a synchronous pipe.
// There are no kernel buffers or real timers in these deadline tests.
type pipeWriter struct {
	*httptest.ResponseRecorder
	conn net.Conn
	r    *bufio.Reader
}

func (w pipeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(w.r, bufio.NewWriter(w.conn)), nil
}

type wire struct {
	t         *testing.T
	ctx       context.Context
	h         *Hub
	wg        sync.WaitGroup
	clients   []*websocket.Conn
	interrupt atomic.Bool
}

func virtual(t *testing.T, run func(*wire)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		c := config.Defaults()
		ctx, cancel := context.WithCancel(t.Context())
		w := &wire{t: t, ctx: ctx, h: New(c.Limits, limits.New(c.Limits), &metrics.Metrics{})}
		defer func() {
			cancel()
			for _, conn := range w.clients {
				conn.Close()
			}
			w.wg.Wait()
			if w.h.stats.Tunnels.Load() != 0 || w.h.stats.Bridges.Load() != 0 || len(w.h.rooms)+len(w.h.routes) != 0 {
				t.Error("leaked state")
			}
		}()
		run(w)
	})
}

func (w *wire) roomCount() int {
	w.h.mu.Lock()
	defer w.h.mu.Unlock()
	return len(w.h.rooms)
}

type interruptedConn struct {
	net.Conn
	interrupt *atomic.Bool
}

func (c interruptedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.interrupt.Swap(false) {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func (w *wire) open() *websocket.Conn {
	client, raw := net.Pipe()
	server := interruptedConn{raw, &w.interrupt}
	w.wg.Go(func() {
		defer server.Close()
		r := bufio.NewReader(server)
		req, err := http.ReadRequest(r)
		if err != nil {
			w.t.Error(err)
			return
		}
		w.h.Serve(pipeWriter{httptest.NewRecorder(), server, r}, req.WithContext(w.ctx), netip.IPv6Loopback())
	})
	d := websocket.Dialer{WriteBufferSize: 1024, Subprotocols: []string{Protocol}, NetDialContext: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
	conn, _, err := d.DialContext(w.ctx, "ws://relay/v1/tunnel", nil)
	if err != nil {
		w.t.Fatal(err)
	}
	w.clients = append(w.clients, conn)
	return conn
}

func (w *wire) send(c *websocket.Conn, s string) {
	w.t.Helper()
	if err := c.WriteMessage(websocket.TextMessage, []byte(s)); err != nil {
		w.t.Fatal(err)
	}
}

func (w *wire) read(c *websocket.Conn, want string) {
	w.t.Helper()
	kind, b, err := c.ReadMessage()
	if err != nil || kind != websocket.TextMessage || string(b) != want {
		w.t.Fatalf("got %q %v, want %s", b, err, want)
	}
}

func (w *wire) pair() (*websocket.Conn, *websocket.Conn) {
	a, b := w.open(), w.open()
	w.send(a, `{"v":1,"op":"reserve","room":"123456"}`)
	w.read(a, `{"v":1,"ok":true,"state":"waiting","expires_in":300}`)
	w.send(b, `{"v":1,"op":"join","room":"123456"}`)
	w.read(a, bridged)
	w.read(b, bridged)
	return a, b
}

func TestFirstFrameDeadline(t *testing.T) {
	virtual(t, func(w *wire) {
		c := w.open()
		start := time.Now()
		if _, _, err := c.ReadMessage(); err == nil || time.Since(start) != 5*time.Second {
			w.t.Fatal("first frame deadline", err, time.Since(start))
		}
	})
}

func TestReleaseOnExpiryAndDisconnect(t *testing.T) {
	virtual(t, func(w *wire) {
		for i := range 3 {
			c := w.open()
			w.send(c, `{"v":1,"op":"reserve","room":"123456","ttl_sec":1}`)
			w.read(c, `{"v":1,"ok":true,"state":"waiting","expires_in":1}`)
			if i == 0 {
				start := time.Now()
				w.read(c, unavailable)
				if time.Since(start) != time.Second {
					w.t.Fatal("TTL")
				}
			}
			c.Close()
			synctest.Wait()
			if w.roomCount() != 0 {
				w.t.Fatal("room leaked")
			}
		}
	})
}

func TestSlowConsumerDeadline(t *testing.T) {
	virtual(t, func(w *wire) {
		a, _ := w.pair()
		payload := bytes.Repeat([]byte("x"), config.MaxFrame)
		for range 4 {
			if err := a.WriteMessage(websocket.BinaryMessage, payload); err != nil {
				w.t.Fatal(err)
			}
		}
		synctest.Wait()
		w.h.mu.Lock()
		target := w.h.rooms["123456"].other
		w.h.mu.Unlock()
		if cap(target.free) != 4 || len(target.free) != 0 || len(target.out) != 3 {
			w.t.Fatal("unbounded or missing backpressure")
		}
		start := time.Now()
		if _, _, err := a.ReadMessage(); err == nil || time.Since(start) != 10*time.Second {
			w.t.Fatal("write deadline", err, time.Since(start))
		}
		synctest.Wait()
		if w.h.stats.WriteErrors.Load() != 1 || w.h.stats.Bytes.Load() != 0 || w.roomCount() != 0 {
			w.t.Fatal("stalled session survived")
		}
	})
}

func TestPingAndIdle(t *testing.T) {
	virtual(t, func(w *wire) {
		a, b := w.pair()
		// Peer b never answers a ping, but keeps reading the control stream.
		var pings int
		b.SetPingHandler(func(string) error { pings++; return nil })
		done := make(chan struct{})
		w.wg.Go(func() { defer close(done); a.ReadMessage() })
		start := time.Now()
		if _, _, err := b.ReadMessage(); err == nil {
			w.t.Fatal("expected disconnect")
		}
		<-done
		if pings != 3 || time.Since(start) != 120*time.Second {
			w.t.Fatal("heartbeat", pings, time.Since(start))
		}
	})
	virtual(t, func(w *wire) {
		a, b := w.pair()
		start := time.Now()
		done := make(chan struct{})
		w.wg.Go(func() { defer close(done); a.ReadMessage() })
		if _, _, err := b.ReadMessage(); err == nil {
			w.t.Fatal("expected disconnect")
		}
		<-done
		if time.Since(start) != 5*time.Minute {
			w.t.Fatal("heartbeat reset idle deadline", time.Since(start))
		}
	})
}

func TestPendingDialExpiry(t *testing.T) {
	virtual(t, func(w *wire) {
		const routeID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		owner := w.open()
		w.send(owner, `{"v":1,"op":"register","route_id":"`+routeID+`","register_token":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI","dial_token_hash":"Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU"}`)
		w.read(owner, registered)
		dialer := w.open()
		w.send(dialer, `{"v":1,"op":"dial","route_id":"`+routeID+`","dial_token":"`+routeID+`"}`)
		if _, _, err := owner.ReadMessage(); err != nil {
			w.t.Fatal(err)
		}
		start := time.Now()
		w.read(dialer, unavailable)
		if time.Since(start) != 30*time.Second {
			w.t.Fatal("dial timeout")
		}
		w.h.mu.Lock()
		defer w.h.mu.Unlock()
		if len(w.h.routes[routeID].pending) != 0 {
			w.t.Fatal("pending dial leaked")
		}
	})
}

func TestActiveBridgeReleasesExpiredName(t *testing.T) {
	virtual(t, func(w *wire) {
		a, b := w.open(), w.open()
		const short = `{"v":1,"op":"reserve","room":"654321","ttl_sec":1}`
		w.send(a, short)
		w.read(a, `{"v":1,"ok":true,"state":"waiting","expires_in":1}`)
		w.send(b, `{"v":1,"op":"join","room":"654321"}`)
		w.read(a, bridged)
		w.read(b, bridged)
		<-time.After(time.Second)
		synctest.Wait()
		if w.roomCount() != 0 || w.h.stats.Bridges.Load() != 1 {
			w.t.Fatal("reservation lifetime tied to bridge")
		}
		next := w.open()
		w.send(next, short)
		w.read(next, `{"v":1,"ok":true,"state":"waiting","expires_in":1}`)
		a.Close()
		b.Close()
		synctest.Wait()
		if w.roomCount() != 1 {
			w.t.Fatal("old connection removed new reservation")
		}
	})
}

func TestCleanCloseDrainsFIFO(t *testing.T) {
	virtual(t, func(w *wire) {
		a, b := w.pair()
		want := [][]byte{[]byte("first"), {}, bytes.Repeat([]byte{42}, config.MaxFrame), []byte("last")}
		// The first output is blocked on net.Pipe until after the Close.
		for _, body := range want {
			if err := a.WriteMessage(websocket.BinaryMessage, body); err != nil {
				w.t.Fatal(err)
			}
		}
		if err := a.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "")); err != nil {
			w.t.Fatal(err)
		}
		if _, _, err := a.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
			w.t.Fatal(err)
		}
		for i, body := range want {
			kind, got, err := b.ReadMessage()
			if err != nil || kind != websocket.BinaryMessage || !bytes.Equal(got, body) {
				w.t.Fatalf("message %d: got %d bytes, %v", i, len(got), err)
			}
		}
		if _, _, err := b.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
			w.t.Fatal(err)
		}
	})
}

func TestCloseInsideFragmentDrainsCompletedMessages(t *testing.T) {
	for _, code := range []int{websocket.CloseNormalClosure, websocket.CloseGoingAway} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			virtual(t, func(w *wire) {
				a, b := w.pair()
				// Keep the destination blocked until the sender's Close is
				// acknowledged. Three messages and one fragment fill the four slots.
				want := [][]byte{[]byte("first"), []byte("second"), []byte("third")}
				for _, body := range want {
					if err := a.WriteMessage(websocket.BinaryMessage, body); err != nil {
						w.t.Fatal(err)
					}
				}
				writer, err := a.NextWriter(websocket.BinaryMessage)
				if err != nil {
					w.t.Fatal(err)
				}
				// Overflow the client's 1024-byte buffer without finishing the
				// message. WriteControl leaves the data writer open.
				if _, err := writer.Write(make([]byte, 1025)); err != nil {
					w.t.Fatal(err)
				}
				if err := a.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, ""), time.Now().Add(time.Second)); err != nil {
					w.t.Fatal(err)
				}
				if _, _, err := a.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
					w.t.Fatal(err)
				}
				for i, body := range want {
					kind, got, err := b.ReadMessage()
					if err != nil || kind != websocket.BinaryMessage || !bytes.Equal(got, body) {
						w.t.Fatalf("message %d: got %q, %v", i, got, err)
					}
				}
				if _, _, err := b.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
					w.t.Fatalf("expected Close after completed messages, got %v", err)
				}
				if w.h.stats.Invalid.Load() != 0 || w.h.stats.Bytes.Load() != uint64(len("firstsecondthird")) {
					w.t.Fatal("fragment counted as a payload or error")
				}
			})
		})
	}
}

func TestDrainUsesSingleDeadline(t *testing.T) {
	virtual(t, func(w *wire) {
		a, b := w.pair()
		for range 3 {
			if err := a.WriteMessage(websocket.BinaryMessage, []byte("queued")); err != nil {
				w.t.Fatal(err)
			}
		}
		if err := a.WriteMessage(websocket.CloseMessage, nil); err != nil {
			w.t.Fatal(err)
		}
		a.ReadMessage()
		start := time.Now()
		<-time.After(8 * time.Second)
		if _, _, err := b.ReadMessage(); err != nil {
			w.t.Fatal(err)
		}
		synctest.Wait()
		w.wg.Wait()
		if elapsed := time.Since(start); elapsed != 10*time.Second || w.h.stats.WriteErrors.Load() != 1 {
			w.t.Fatal("drain deadline", elapsed)
		}
	})
}

func TestInterruptedReadIsNotForwarded(t *testing.T) {
	virtual(t, func(w *wire) {
		a, b := w.pair()
		// Return a transport error together with the first, non-final
		// fragment. The codec will surface it when reading the continuation.
		w.interrupt.Store(true)
		writer, err := a.NextWriter(websocket.BinaryMessage)
		if err != nil {
			w.t.Fatal(err)
		}
		if _, err = writer.Write(make([]byte, 1025)); err != nil {
			w.t.Fatal(err)
		}
		if _, data, err := b.ReadMessage(); err == nil || len(data) != 0 {
			w.t.Fatal("partial frame was forwarded")
		}
		synctest.Wait()
		if w.h.stats.Invalid.Load() != 1 || w.h.stats.Bytes.Load() != 0 {
			w.t.Fatal("interrupted message accepted")
		}
	})
}

func TestMessageBoundaries(t *testing.T) {
	for _, n := range []int{0, 1, config.MaxFrame, config.MaxFrame + 1} {
		data := make([]byte, n)
		got, err := readPayload(bytes.NewReader(data), make([]byte, config.MaxFrame))
		if n > config.MaxFrame {
			if err != websocket.ErrReadLimit {
				t.Fatal("oversize accepted")
			}
		} else if got != n || err != nil {
			t.Fatal(n, got, err)
		}
		got, err = readPayload(io.MultiReader(bytes.NewReader(data), errorReader{}), make([]byte, config.MaxFrame+1))
		if got != 0 || err != io.ErrUnexpectedEOF {
			t.Fatal("interrupted payload", n, got, err)
		}
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestZeroLengthAndPingBudgets(t *testing.T) {
	virtual(t, func(w *wire) {
		w.h.cfg.SessionBytes = 65
		a, b := w.pair()
		for _, payload := range [][]byte{nil, {1}} {
			if err := a.WriteMessage(websocket.BinaryMessage, payload); err != nil {
				w.t.Fatal(err)
			}
			if _, got, err := b.ReadMessage(); err != nil || !bytes.Equal(got, payload) {
				w.t.Fatal(err)
			}
		}
		if err := a.WriteMessage(websocket.BinaryMessage, nil); err != nil {
			w.t.Fatal(err)
		}
		if _, _, err := b.ReadMessage(); err == nil || w.h.stats.Bytes.Load() != 1 || w.h.stats.Rejected.Load() != 1 {
			w.t.Fatal("empty frame budget")
		}
	})
	virtual(t, func(w *wire) {
		w.h.cfg.PingRate = 1
		a, _ := w.pair()
		pong := make(chan struct{}, 1)
		a.SetPongHandler(func(string) error { pong <- struct{}{}; return nil })
		done := make(chan error, 1)
		w.wg.Go(func() { _, _, err := a.ReadMessage(); done <- err })
		if err := a.WriteMessage(websocket.PingMessage, nil); err != nil {
			w.t.Fatal(err)
		}
		<-pong
		if err := a.WriteMessage(websocket.PingMessage, nil); err != nil {
			w.t.Fatal(err)
		}
		if err := <-done; err == nil || w.h.stats.Rejected.Load() != 1 {
			w.t.Fatal("ping limit")
		}
	})
}

func TestActiveBridgeSurvivesSourceChurn(t *testing.T) {
	virtual(t, func(w *wire) {
		w.h.cfg.PingInterval = 2 * time.Minute
		ip := netip.IPv6Loopback()
		if !w.h.limits.Acquire(ip, true) {
			w.t.Fatal("admission")
		}
		defer w.h.limits.Release(ip, true)
		a, b := w.pair()
		<-time.After(time.Minute)
		w.h.limits.Sweep()
		for i := range 65537 {
			w.h.limits.Read(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
		}
		if err := a.WriteMessage(websocket.BinaryMessage, []byte("live")); err != nil {
			w.t.Fatal(err)
		}
		if _, got, err := b.ReadMessage(); err != nil || string(got) != "live" {
			w.t.Fatal("bridge dropped", err)
		}
	})
}
