// Package limits keeps short-lived admission and traffic counters in memory.
package limits

import (
	"container/list"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
)

// ClientIP walks the forwarding chain from the trusted end, stopping at the
// first untrusted hop. An invalid hop never authorizes a client-supplied prefix.
func ClientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := remote.Addr().Unmap()
	if len(trusted) == 0 {
		return ip
	}
	chain := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(chain) - 1; i >= 0 && Trusted(ip, trusted); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil || next.Zone() != "" {
			break
		}
		ip = next.Unmap()
	}
	return ip
}

func Trusted(ip netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Bucket applies after proxy trust has been resolved against the full address.
func Bucket(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

type window struct {
	upgrades, reserves, puts, reads, deletes int
	bytes                                    int64
	idle                                     *list.Element
}

type mailboxWindow struct {
	puts   int
	recent *list.Element
}

type connections struct{ total, boxes int }

const maxSources = 65536

type Limiter struct {
	mu                sync.Mutex
	cfg               config.Limits
	now               func() time.Time
	until             time.Time
	active, boxActive int
	conns             map[netip.Addr]connections
	ips               map[netip.Addr]*window
	idle              list.List
	boxes             map[string]*mailboxWindow
	boxOrder          list.List
}

func New(cfg config.Limits) *Limiter {
	return &Limiter{cfg: cfg, now: time.Now, conns: make(map[netip.Addr]connections)}
}

func (l *Limiter) rotate() {
	if now := l.now(); !now.Before(l.until) {
		l.until = now.Add(time.Minute)
		l.idle.Init()
		l.ips = make(map[netip.Addr]*window, len(l.conns))
		for ip := range l.conns {
			l.ips[ip] = &window{}
		}
		l.boxOrder.Init()
		l.boxes = make(map[string]*mailboxWindow)
	}
}

func (l *Limiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rotate()
}

// Only idle sources are eligible for eviction. Active sources have a slot
// reserved until their last connection is released, including across resets.
func (l *Limiter) source(ip netip.Addr) *window {
	l.rotate()
	if w := l.ips[ip]; w != nil {
		if w.idle != nil {
			l.idle.MoveToBack(w.idle)
		}
		return w
	}
	if len(l.ips) >= maxSources {
		old := l.idle.Front()
		if old == nil {
			return nil
		}
		delete(l.ips, l.idle.Remove(old).(netip.Addr))
	}
	w := &window{idle: l.idle.PushBack(ip)}
	l.ips[ip] = w
	return w
}

func (l *Limiter) Acquire(ip netip.Addr, tunnel bool) bool {
	ip = Bucket(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.conns[ip]
	if l.active >= l.cfg.Connections || c.total >= l.cfg.IPConnections {
		return false
	}
	if !tunnel && (l.boxActive >= l.cfg.BoxConcurrency || c.boxes >= l.cfg.IPBoxConcurrency) {
		return false
	}
	w := l.source(ip)
	if w == nil || (tunnel && w.upgrades >= l.cfg.ConnectRate) {
		return false
	}
	if w.idle != nil {
		l.idle.Remove(w.idle)
		w.idle = nil
	}
	if tunnel {
		w.upgrades++
	} else {
		c.boxes++
		l.boxActive++
	}
	c.total++
	l.conns[ip] = c
	l.active++
	return true
}

func (l *Limiter) Release(ip netip.Addr, tunnel bool) {
	ip = Bucket(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.conns[ip]
	l.active--
	if !tunnel {
		l.boxActive--
		c.boxes--
	}
	c.total--
	if c.total == 0 {
		delete(l.conns, ip)
		l.ips[ip].idle = l.idle.PushBack(ip)
	} else {
		l.conns[ip] = c
	}
}

func (l *Limiter) Reserve(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.source(Bucket(ip))
	if w == nil || w.reserves >= l.cfg.ReserveRate {
		return false
	}
	w.reserves++
	return true
}

func (l *Limiter) Read(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.source(Bucket(ip))
	if w == nil || w.reads >= l.cfg.ReadRate {
		return false
	}
	w.reads++
	return true
}

func (l *Limiter) Delete(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.source(Bucket(ip))
	if w == nil || w.deletes >= l.cfg.DeleteRate {
		return false
	}
	w.deletes++
	return true
}

// PutTicket holds a charge against its original source window.
type PutTicket struct {
	l *Limiter
	w *window
}

// PutIP charges the attempt immediately. Only a mailbox-specific rate
// rejection refunds it.
func (l *Limiter) PutIP(ip netip.Addr) *PutTicket {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.source(Bucket(ip))
	if w == nil || w.puts >= l.cfg.PutRate {
		return nil
	}
	w.puts++
	return &PutTicket{l, w}
}

func (p *PutTicket) Refund() {
	p.l.mu.Lock()
	defer p.l.mu.Unlock()
	if p.w != nil {
		p.w.puts--
		p.w = nil
	}
}

// CanCreateMailbox checks a possible recreation after deletion or expiry.
// Uncommitted names never allocate counters or affect recency.
func (l *Limiter) CanCreateMailbox(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rotate()
	w := l.boxes[key]
	return w == nil || w.puts < l.cfg.MailboxRate
}

// PutMailbox counts authenticated update attempts and committed creates.
func (l *Limiter) PutMailbox(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rotate()
	w := l.boxes[key]
	if w == nil {
		if len(l.boxes) >= maxSources {
			delete(l.boxes, l.boxOrder.Remove(l.boxOrder.Front()).(string))
		}
		w = &mailboxWindow{recent: l.boxOrder.PushBack(key)}
		l.boxes[key] = w
	} else {
		l.boxOrder.MoveToBack(w.recent)
	}
	if w.puts >= l.cfg.MailboxRate {
		return false
	}
	w.puts++
	return true
}

func (l *Limiter) Send(ip netip.Addr, n int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.source(Bucket(ip))
	if w == nil || n < 0 || n > l.cfg.IPBytes-w.bytes {
		return false
	}
	w.bytes += n
	return true
}
