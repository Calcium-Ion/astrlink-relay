package tunnel

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/crypto"
	"github.com/Calcium-Ion/astrlink-relay/internal/limits"
	"github.com/Calcium-Ion/astrlink-relay/internal/metrics"
)

// The hub lock orders registry changes, timers and bridge admission. No network
// call or blocking queue send is made while it is held.
type Hub struct {
	mu     sync.Mutex
	cfg    config.Limits
	limits *limits.Limiter
	stats  *metrics.Metrics
	rooms  map[string]*peer
	routes map[string]*route
}

type route struct {
	id             string
	owner          *peer
	register, dial crypto.Hash
	pending        map[string]*peer
}

type bridge struct {
	remaining int64
	last      time.Time
	timer     *time.Timer
}

func New(cfg config.Limits, l *limits.Limiter, m *metrics.Metrics) *Hub {
	return &Hub{cfg: cfg, limits: l, stats: m, rooms: make(map[string]*peer), routes: make(map[string]*route)}
}

func (h *Hub) match(p *peer, c control) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch c.op {
	case "reserve", "join":
		owner := h.rooms[c.room]
		if owner != nil && !time.Now().Before(owner.expires) {
			h.timeout(owner)
			owner = nil
		}
		if c.op == "join" {
			if owner == nil || owner.other != nil {
				return unavailable
			}
			h.pair(owner, p)
			return ""
		}
		if !h.limits.Reserve(p.ip) {
			return limited
		}
		if owner != nil {
			return taken
		}
		h.rooms[c.room] = p
		p.room = c.room
		h.expire(p, time.Duration(c.ttl)*time.Second)
		p.notify(fmt.Sprintf(`{"v":1,"ok":true,"state":"waiting","expires_in":%d}`, c.ttl))
	case "register":
		if old := h.routes[c.route]; old != nil {
			if !old.register.Matches(c.token) {
				return unavailable
			}
			h.drop(old.owner, "")
		}
		p.route = &route{id: c.route, owner: p, register: c.token, dial: c.dialHash, pending: make(map[string]*peer)}
		h.routes[c.route] = p.route
		p.notify(registered)
	case "dial":
		r := h.routes[c.route]
		var want crypto.Hash
		if r != nil {
			want = r.dial
		}
		if !want.Matches(c.token) || r == nil {
			return unavailable
		}
		var id [32]byte
		rand.Read(id[:])
		sid := base64.RawURLEncoding.EncodeToString(id[:])
		if !r.owner.notify(`{"v":1,"op":"incoming","session_id":"` + sid + `"}`) {
			return unavailable
		}
		p.route, p.session = r, sid
		r.pending[sid] = p
		h.expire(p, h.cfg.DialTimeout)
	case "accept":
		r := h.routes[c.route]
		var want crypto.Hash
		if r != nil {
			want = r.register
		}
		if !want.Matches(c.token) || r == nil {
			return unavailable
		}
		dialer := r.pending[c.session]
		if dialer == nil {
			return unavailable
		}
		if !time.Now().Before(dialer.expires) {
			h.drop(dialer, unavailable)
			return unavailable
		}
		delete(r.pending, c.session)
		dialer.route = nil
		h.pair(dialer, p)
	default:
		return invalid
	}
	return ""
}

func (h *Hub) expire(p *peer, d time.Duration) {
	p.expires = time.Now().Add(d)
	p.wait = time.AfterFunc(d, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.timeout(p)
	})
}

// A room number has a hard lifetime even if the joined clients keep their
// bridge busy. Detach that name without disturbing an established session.
func (h *Hub) timeout(p *peer) {
	if p.closed {
		return
	}
	if p.other == nil {
		h.drop(p, unavailable)
	} else if p.room != "" {
		delete(h.rooms, p.room)
		p.room = ""
	}
}

func (h *Hub) pair(a, b *peer) {
	if a.room == "" {
		a.wait.Stop()
	}
	link := &bridge{remaining: h.cfg.SessionBytes, last: time.Now()}
	a.other, b.other = b, a
	for _, p := range []*peer{a, b} {
		p.link = link
		// A slot includes the message being read or written. Allocate its
		// payload lazily and recycle it only after the socket write completes.
		p.free = make(chan []byte, h.slots())
		for range cap(p.free) {
			p.free <- nil
		}
		// Only a reservation acknowledgement can precede this transition.
		p.notify(bridged)
	}
	link.timer = time.AfterFunc(h.cfg.IdleTimeout, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if a.closed {
			return
		}
		if left := h.cfg.IdleTimeout - time.Since(link.last); left > 0 {
			link.timer.Reset(left)
			return
		}
		h.drop(a, "")
	})
	h.stats.Bridges.Add(1)
	h.stats.Sessions.Add(1)
}

func (h *Hub) slots() int { return min(64, h.cfg.BufferBytes/h.cfg.FrameBytes) }

func (h *Hub) consume(p *peer, n int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p.closed {
		return false
	}
	charge := n
	if charge == 0 {
		charge = 64
	}
	if charge > p.link.remaining || !h.limits.Send(p.ip, charge) {
		h.stats.Rejected.Add(1)
		return false
	}
	p.link.remaining -= charge
	if n > 0 {
		p.link.last = time.Now()
	}
	return true
}

// Only the sender reads its Close frame. All of its previously accepted
// messages are now in the destination FIFO or already being written.
func (h *Hub) graceful(p *peer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !p.closed && p.other != nil {
		p.other.drainUntil = time.Now().Add(h.cfg.WriteTimeout)
	}
	h.drop(p, "")
}

func (h *Hub) disconnect(p *peer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.drop(p, "")
}

// drop runs once per peer under h.mu. Claimed dials have detached from the
// registration, so replacing a control connection leaves live bridges intact.
func (h *Hub) drop(p *peer, final string) {
	if p.closed {
		return
	}
	p.closed = true
	if p.wait != nil {
		p.wait.Stop()
	}
	if p.room != "" {
		delete(h.rooms, p.room)
	}
	if r := p.route; r != nil {
		if r.owner == p {
			delete(h.routes, r.id)
			for _, dialer := range r.pending {
				h.drop(dialer, unavailable)
			}
		} else {
			delete(r.pending, p.session)
		}
	}
	if p.other != nil && !p.other.closed {
		p.link.timer.Stop()
		h.stats.Bridges.Add(-1)
		h.drop(p.other, "")
	}
	if final == unavailable {
		h.stats.Unavailable.Add(1)
	}
	p.final = final
	close(p.done)
}
