package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/limits"
	"github.com/Calcium-Ion/astrlink-relay/internal/tunnel"
)

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func testCert(t *testing.T, c *config.Config) *x509.CertPool {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	c.TLSCert, c.TLSKey = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(c.TLSCert, cert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.TLSKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("test certificate")
	}
	return roots
}

func TestTLSIsolationAndShutdown(t *testing.T) {
	c := config.Defaults()
	roots := testCert(t, &c)
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	public, private := listen(t), listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.Serve(ctx, public, private); err != nil {
			t.Error(err)
		}
	}()
	defer func() { cancel(); <-done }()
	address := public.Addr().String()
	old, err := tls.Dial("tcp", address, &tls.Config{RootCAs: roots, MaxVersion: tls.VersionTLS12})
	if err == nil {
		old.Close()
		t.Fatal("TLS 1.2 accepted")
	}
	tc := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
	defer client.CloseIdleConnections()
	get := func(url string, status int) string {
		t.Helper()
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status {
			t.Fatal(resp.Status, err)
		}
		return string(b)
	}
	if get("https://"+address+"/healthz", 200) != "ok\n" {
		t.Fatal("health")
	}
	get("https://"+address+"/metrics", 404)
	metricsAddress := "http://" + private.Addr().String()
	get(metricsAddress+"/healthz", 404)
	d := websocket.Dialer{Subprotocols: []string{tunnel.Protocol}, TLSClientConfig: tc}
	open := func() *websocket.Conn {
		t.Helper()
		conn, _, err := d.DialContext(ctx, "wss://"+address+tunnel.Path, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	a := open()
	if err := a.WriteMessage(websocket.TextMessage, []byte(`{"v":1,"op":"reserve","room":"987654"}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.ReadMessage(); err != nil {
		t.Fatal(err)
	}
	stats := get(metricsAddress+"/metrics", 200)
	if !strings.Contains(stats, "astrlink_active_tunnels 1\n") || strings.Contains(stats, "987654") || strings.Contains(stats, "127.0.0.1") {
		t.Fatal("metrics isolation", stats)
	}
	b := open() // Still waiting for the first frame when the service stops.
	cancel()
	<-done
	for _, conn := range []*websocket.Conn{a, b} {
		if _, _, err := conn.ReadMessage(); err == nil {
			t.Fatal("upgrade survived shutdown")
		}
	}
	if s.stats.Tunnels.Load() != 0 {
		t.Fatal("tunnel leaked")
	}
}

func TestTrustedIngress(t *testing.T) {
	c := config.Defaults()
	c.Listen, c.TrustProxy, c.Trusted = ":8080", true, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	for addr, status := range map[string]int{"198.51.100.4:1": 200, "192.0.2.1:3": 403} {
		req := httptest.NewRequest("GET", "/healthz", nil)
		req.RemoteAddr = addr
		req.Header.Set("X-Forwarded-For", "198.51.100.4")
		r := httptest.NewRecorder()
		s.serveHTTP(r, req)
		if r.Code != status {
			t.Errorf("got %d for %s", r.Code, addr)
		}
	}
}

func TestRejectNonLoopbackMetrics(t *testing.T) {
	s, err := New(config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	private, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Serve(t.Context(), listen(t), private); err == nil {
		t.Fatal("metrics publicly exposed")
	}
}

func TestHealthAndMissingClose(t *testing.T) {
	s, err := New(config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	for path, status := range map[string]int{"/healthz": 200, "/healthz?": 404, "/healthz?x": 404, "/hea%6cthz": 404, "/missing": 404, "/v1/box/" + strings.Repeat("a", 64): 404} {
		w := httptest.NewRecorder()
		s.serveHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != status || w.Header().Get("Connection") != "close" {
			t.Fatal(path, w.Code, w.Header())
		}
	}
}

type remoteConn struct {
	net.Conn
	remote *net.TCPAddr
}

func (c remoteConn) RemoteAddr() net.Addr { return c.remote }

type pipeListener struct {
	pending []net.Conn
}

func (l *pipeListener) Accept() (net.Conn, error) {
	if len(l.pending) == 0 {
		return nil, net.ErrClosed
	}
	c := l.pending[0]
	l.pending = l.pending[1:]
	return c, nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *pipeListener) Close() error {
	for _, c := range l.pending {
		c.Close()
	}
	l.pending = nil
	return nil
}

func TestSocketLimitBeforeHeaders(t *testing.T) {
	cfg := config.Defaults()
	cfg.IPConnections = 1
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Queue idle clients with distinct source IPs without requiring loopback aliases.
	pipes := &pipeListener{}
	defer pipes.Close()
	queue := func(addr string) net.Conn {
		client, server := net.Pipe()
		t.Cleanup(func() { client.Close() })
		remote := net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))
		pipes.pending = append(pipes.pending, remoteConn{server, remote})
		return client
	}
	queue("198.51.100.1:1001")
	extra := queue("198.51.100.1:1002")
	queue("198.51.100.2:1001")
	ln := &boundedListener{Listener: pipes, limit: 4, perIP: s.ipSockets, byIP: make(map[netip.Addr]int), stats: s.stats}
	first, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if got := second.RemoteAddr().String(); got != "198.51.100.2:1001" {
		t.Fatalf("second admitted client = %s, want 198.51.100.2:1001", got)
	}
	if got := s.stats.Rejected.Load(); got != 1 {
		t.Fatalf("rejected sockets = %d, want 1", got)
	}
	extra.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := extra.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("rejected client read = %v, want EOF", err)
	}
	first.Close()
	first.Close()
	second.Close()
	if ln.active != 0 || len(ln.byIP) != 0 {
		t.Fatal("leaked socket accounting")
	}
	a, b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	if !ln.reserve(limits.Bucket(a)) || ln.reserve(limits.Bucket(b)) {
		t.Fatal("split IPv6 socket budget")
	}
	ln.release(limits.Bucket(a))
}

type observedListener struct {
	net.Listener
	closed chan struct{}
	once   sync.Once
}

func (l *observedListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { close(l.closed) })
	return err
}

func TestShutdownDrainsPutAndReleasesLease(t *testing.T) {
	c := config.Defaults()
	c.BoxStore, c.BoxDir, c.MasterKey = "disk", t.TempDir(), bytes.Repeat([]byte{1}, 32)
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	public := &observedListener{Listener: listen(t), closed: make(chan struct{})}
	private := &observedListener{Listener: listen(t), closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.Serve(ctx, public, private); err != nil {
			t.Error(err)
		}
	}()
	defer func() { cancel(); <-done }()
	conn, err := net.Dial("tcp", public.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The interim response proves the real handler passed preflight and
	// is waiting for the body. Both listeners must stop before the body arrives.
	req := "PUT /v1/box/" + strings.Repeat("1", 64) + " HTTP/1.1\r\n" +
		"Host: relay\r\nContent-Length: 4\r\nExpect: 100-continue\r\nIf-None-Match: *\r\n" +
		"X-AstrLink-Box-Token: write\r\nX-AstrLink-Read-Token-Hash: ulAFpAz1IS5KwBkBBMwSftqwEylLtxJ5qXWyeoCYLUU\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != 100 {
		t.Fatal("missing barrier", res, err)
	}
	res.Body.Close()
	cancel()
	<-public.closed
	<-private.closed
	select {
	case <-done:
		t.Fatal("shutdown returned during PUT")
	default:
	}
	if other, err := New(c); err == nil {
		other.boxes.Store.Close()
		t.Fatal("lease released while handler active")
	}
	if _, err := io.WriteString(conn, "data"); err != nil {
		t.Fatal(err)
	}
	res, err = http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != 200 {
		t.Fatal("in-flight PUT canceled", res, err)
	}
	res.Body.Close()
	<-done
	restored, err := New(c)
	if err != nil {
		t.Fatal("lease not released", err)
	}
	defer restored.boxes.Store.Close()
	if restored.stats.BoxBytes.Load() != 4 {
		t.Fatal("write lost")
	}
}

func TestBoundedBoxAdmission(t *testing.T) {
	c := config.Defaults()
	c.IPBoxConcurrency, c.BoxConcurrency = 1, 2
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("2001:db8::1")
	if !s.limits.Acquire(ip, false) {
		t.Fatal("initial box request")
	}
	defer s.limits.Release(ip, false)
	for addr, status := range map[string]int{"[2001:db8::2]:12": 429, "[2001:db8:0:1::1]:12": 404} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/v1/box/"+strings.Repeat("0", 64), nil)
		r.RemoteAddr = addr
		s.serveHTTP(w, r)
		if w.Code != status {
			t.Fatal(addr, w.Code)
		}
		if got := w.Result().Header.Get("Cache-Control"); got != "no-store, no-transform" {
			t.Fatalf("%d: Cache-Control = %q", status, got)
		}
	}
}
