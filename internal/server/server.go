// Package server assembles the relay and a separate, private metrics listener.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Calcium-Ion/astrlink-relay/internal/box"
	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/limits"
	"github.com/Calcium-Ion/astrlink-relay/internal/metrics"
	"github.com/Calcium-Ion/astrlink-relay/internal/tunnel"
)

type Server struct {
	address, metricsAddress string
	tls                     *tls.Config
	trusted                 []netip.Prefix
	maxConns, ipSockets     int
	stats                   *metrics.Metrics
	limits                  *limits.Limiter
	hub                     *tunnel.Hub
	boxes                   box.Handler
	mu                      sync.Mutex
	closing                 bool
	handlers                sync.WaitGroup
}

func New(c config.Config) (*Server, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	stats := &metrics.Metrics{}
	l := limits.New(c.Limits)
	s := &Server{address: c.Listen, metricsAddress: c.Metrics, trusted: c.Trusted, maxConns: c.Connections, stats: stats, limits: l,
		hub: tunnel.New(c.Limits, l, stats)}
	if !c.TrustProxy {
		s.ipSockets = c.IPConnections
	}
	if c.TLSCert != "" {
		pair, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
		if err != nil {
			return nil, errors.New("unable to load TLS certificate and key")
		}
		s.tls = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}
	}
	store, err := box.New(c, stats, time.Now)
	if err != nil {
		return nil, errors.New("unable to open mailbox storage")
	}
	s.boxes = box.Handler{Store: store, Limits: l, MaxBytes: c.BoxBytes}
	return s, nil
}

// Dispatch exact paths directly. Automatic slash redirects could reflect a
// sensitive path or query into a Location header.
func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	isBox := strings.HasPrefix(r.URL.Path, box.Path)
	// Admission failures bypass the box handler.
	reject := func(status int) {
		if isBox {
			w.Header().Set("Cache-Control", box.CacheControl)
		}
		w.WriteHeader(status)
	}
	if r.TLS == nil && len(s.trusted) > 0 {
		remote, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || (!remote.Addr().IsLoopback() && !limits.Trusted(remote.Addr().Unmap(), s.trusted)) {
			reject(http.StatusForbidden)
			return
		}
	}
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet && r.URL.RawQuery == "" && !r.URL.ForceQuery && r.URL.RawPath == "" {
		w.Header().Set("Connection", "close")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
		return
	}
	ws := r.URL.Path == tunnel.Path
	if !ws && !isBox {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	// Gate new work before waiting. Shutdown does not track hijacked
	// connections, and a forced HTTP close can outlive a disk operation.
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		reject(http.StatusServiceUnavailable)
		return
	}
	s.handlers.Add(1)
	s.mu.Unlock()
	defer s.handlers.Done()
	ip := limits.ClientIP(r, s.trusted)
	if !s.limits.Acquire(ip, ws) {
		s.stats.Rejected.Add(1)
		reject(http.StatusTooManyRequests)
		return
	}
	defer s.limits.Release(ip, ws)
	if !ws {
		s.boxes.Serve(w, r, ip)
		return
	}
	s.hub.Serve(w, r, ip)
}

func (s *Server) Run(ctx context.Context) error {
	public, err := net.Listen("tcp", s.address)
	if err != nil {
		s.boxes.Store.Close()
		return errors.New("unable to bind relay listener")
	}
	private, err := net.Listen("tcp", s.metricsAddress)
	if err != nil {
		public.Close()
		s.boxes.Store.Close()
		return errors.New("unable to bind metrics listener")
	}
	return s.Serve(ctx, public, private)
}

func httpServer(ctx context.Context, h http.Handler) *http.Server {
	return &http.Server{
		Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		// The standard logger can include client addresses and TLS diagnostics.
		ErrorLog:    log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
}

// Serve takes ownership of both listeners. A Server is single-use.
func (s *Server) Serve(ctx context.Context, public, private net.Listener) error {
	defer s.boxes.Store.Close()
	defer public.Close()
	defer private.Close()
	addr, ok := private.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		return errors.New("metrics listener must be loopback")
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	// Ordinary requests retain their transport cancellation and may finish
	// during shutdown. Upgraded sockets and maintenance stop immediately.
	base, force := context.WithCancel(context.WithoutCancel(ctx))
	defer force()
	api := httpServer(base, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == tunnel.Path {
			r = r.WithContext(run)
		}
		s.serveHTTP(w, r)
	}))
	api.TLSConfig = s.tls
	prom := httpServer(base, s.stats)
	listener := &boundedListener{Listener: public, limit: s.maxConns, perIP: s.ipSockets, byIP: make(map[netip.Addr]int), stats: s.stats}
	errs := make(chan error, 2)
	var workers sync.WaitGroup
	workers.Go(func() {
		if s.tls != nil {
			errs <- api.ServeTLS(listener, "", "")
		} else {
			errs <- api.Serve(listener)
		}
	})
	workers.Go(func() { errs <- prom.Serve(private) })
	workers.Go(func() { s.boxes.Store.Run(run) })
	workers.Go(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-run.Done():
				return
			case <-ticker.C:
				s.limits.Sweep()
			}
		}
	})
	var result error
	select {
	case <-ctx.Done():
	case <-errs:
		result = errors.New("relay listener stopped")
	}
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	cancel()
	stopped := make(chan error, 2)
	for _, srv := range []*http.Server{api, prom} {
		workers.Go(func() {
			drain, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			err := srv.Shutdown(drain)
			if err != nil {
				srv.Close()
			}
			stopped <- err
		})
	}
	for range 2 {
		if err := <-stopped; err != nil {
			result = errors.New("HTTP shutdown incomplete")
		}
	}
	force()
	s.handlers.Wait()
	workers.Wait()
	return result
}

// Bound accepted sockets (including idle HTTP keep-alives and handshakes)
// separately from request admission, which also covers multiplexed streams.
type boundedListener struct {
	net.Listener
	stats                *metrics.Metrics
	mu                   sync.Mutex
	active, limit, perIP int
	byIP                 map[netip.Addr]int
}

func (l *boundedListener) reserve(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active >= l.limit || (l.perIP > 0 && l.byIP[ip] >= l.perIP) {
		return false
	}
	l.active++
	if l.perIP > 0 {
		l.byIP[ip]++
	}
	return true
}

func (l *boundedListener) release(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.active--
	if l.perIP > 0 {
		l.byIP[ip]--
		if l.byIP[ip] == 0 {
			delete(l.byIP, ip)
		}
	}
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
		ip := limits.Bucket(remote.Addr())
		if l.reserve(ip) {
			return &countedConn{Conn: conn, listener: l, ip: ip}, nil
		}
		l.stats.Rejected.Add(1)
		conn.Close()
	}
}

type countedConn struct {
	net.Conn
	listener *boundedListener
	ip       netip.Addr
	once     sync.Once
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.listener.release(c.ip) })
	return err
}
