// Package v1_test checks the wire contract using only HTTP and WebSocket clients.
package v1_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/server"
)

const (
	subprotocol = "astrlink-relay.v1"
	reserve     = `{"v":1,"op":"reserve","room":"654321","ttl_sec":300}`
	waiting     = `{"v":1,"ok":true,"state":"waiting","expires_in":300}`
	join        = `{"v":1,"op":"join","room":"654321"}`
	bridged     = `{"v":1,"ok":true,"state":"bridged"}`
	unavailable = `{"v":1,"ok":false,"code":"UNAVAILABLE"}`
	registered  = `{"v":1,"ok":true,"state":"registered"}`
	route       = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	regToken    = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
	dialToken   = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM"
	dialHash    = "ZIqlxXn7MPOK90TZfW7IQMepEnekmaDXgPPnMU7KCQs"
	wrong       = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ"
	register    = `{"v":1,"op":"register","route_id":"` + route + `","register_token":"` + regToken + `","dial_token_hash":"` + dialHash + `"}`
	dial        = `{"v":1,"op":"dial","route_id":"` + route + `","dial_token":"` + dialToken + `"}`
)

type relay struct {
	t                 *testing.T
	base, ws, metrics string
	client            *http.Client
}

func start(t *testing.T, c config.Config) *relay {
	t.Helper()
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	api, metrics := listen(), listen()
	c.Listen, c.Metrics = api.Addr().String(), metrics.Addr().String()
	s, err := server.New(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, api, metrics) }()
	client := &http.Client{Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(func() {
		client.CloseIdleConnections()
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return &relay{t: t, base: "http://" + c.Listen, ws: "ws://" + c.Listen + "/v1/tunnel", metrics: "http://" + c.Metrics + "/metrics", client: client}
}

func (r *relay) open(first string) *websocket.Conn {
	r.t.Helper()
	d := websocket.Dialer{Subprotocols: []string{subprotocol}}
	c, _, err := d.DialContext(r.t.Context(), r.ws, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	if c.Subprotocol() != subprotocol {
		r.t.Fatal("wrong subprotocol")
	}
	if first != "" {
		r.send(c, websocket.TextMessage, []byte(first))
	}
	return c
}

func (r *relay) send(c *websocket.Conn, kind int, b []byte) {
	r.t.Helper()
	if err := c.WriteMessage(kind, b); err != nil {
		r.t.Fatal(err)
	}
}

func (r *relay) receive(c *websocket.Conn, kind int) []byte {
	r.t.Helper()
	k, b, err := c.ReadMessage()
	if err != nil || k != kind {
		r.t.Fatalf("read kind %d: %v", k, err)
	}
	return b
}

func (r *relay) expect(c *websocket.Conn, want string) {
	r.t.Helper()
	if got := string(r.receive(c, websocket.TextMessage)); got != want {
		r.t.Fatalf("got %s, want %s", got, want)
	}
}

func (r *relay) closed(c *websocket.Conn) {
	r.t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil && !errors.Is(err, net.ErrClosed) {
		r.t.Fatal(err)
	}
	k, b, err := c.ReadMessage()
	var netErr net.Error
	if err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
		r.t.Fatalf("expected disconnect, got kind %d, %d bytes, %v", k, len(b), err)
	}
}

func (r *relay) finish(c *websocket.Conn) {
	r.t.Helper()
	r.send(c, websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
	r.closed(c)
}

func (r *relay) pair() (*websocket.Conn, *websocket.Conn) {
	r.t.Helper()
	a := r.open(reserve)
	r.expect(a, waiting)
	b := r.open(join)
	r.expect(a, bridged)
	r.expect(b, bridged)
	return a, b
}

func (r *relay) forward(a, b *websocket.Conn, data []byte) {
	r.t.Helper()
	r.send(a, websocket.BinaryMessage, data)
	if !bytes.Equal(r.receive(b, websocket.BinaryMessage), data) {
		r.t.Fatal("payload changed")
	}
}

func TestUpgradeAndControl(t *testing.T) {
	r := start(t, config.Defaults())
	for _, target := range []string{
		r.ws, strings.Replace(r.ws, "/tunnel", "/%74unnel", 1), r.ws + "?",
		r.ws + "?token=x", r.ws + "?route_id=x", r.ws + "?room=654321",
		r.ws + "?register_token=x", r.ws + "?dial_token=x", r.ws + "?%74oken=x",
	} {
		d := websocket.Dialer{}
		if target != r.ws {
			d.Subprotocols = []string{subprotocol}
		}
		c, resp, err := d.DialContext(t.Context(), target, nil)
		if err == nil {
			c.Close()
			t.Fatal("bad upgrade accepted", target)
		}
		if resp == nil || resp.StatusCode != 400 {
			t.Fatalf("upgrade to %s returned %v", target, resp)
		}
		resp.Body.Close()
	}
	for _, bad := range []string{
		`{"v":1,"op":"reserve","room":"123456","room":"654321"}`,
		`{"v":1,"op":"reserve","room":"123456","\u0072oom":"654321"}`,
		`{"v":1,"op":"reserve","room":"654321","ttl_sec":301}`,
		`{"v":1,"op":"reserve","room":"654321","opaque":true}`,
		`{"v":1,"op":"reserve","room":"654321"}{}`,
	} {
		r.expect(r.open(bad), `{"v":1,"ok":false,"code":"INVALID"}`)
	}
	c := r.open("")
	r.send(c, websocket.BinaryMessage, []byte(reserve))
	r.expect(c, `{"v":1,"ok":false,"code":"INVALID"}`)
	full := reserve + strings.Repeat(" ", 4096-len(reserve))
	r.closed(r.open(full + " "))
	c = r.open(full)
	r.expect(c, waiting)
	r.finish(c)
	r.expect(r.open(join), unavailable)
}

func TestSingleJoinAndRelease(t *testing.T) {
	r := start(t, config.Defaults())
	a := r.open(reserve)
	r.expect(a, waiting)
	r.expect(r.open(reserve), `{"v":1,"ok":false,"code":"ROOM_TAKEN"}`)
	x, y := r.open(""), r.open("")
	ready := make(chan struct{})
	done := make(chan error, 2)
	for _, c := range []*websocket.Conn{x, y} {
		go func() { <-ready; done <- c.WriteMessage(websocket.TextMessage, []byte(join)) }()
	}
	close(ready)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	r.expect(a, bridged)
	s1, s2 := string(r.receive(x, websocket.TextMessage)), string(r.receive(y, websocket.TextMessage))
	if s1 == unavailable {
		x, y = y, x
		s1, s2 = s2, s1
	}
	if s1 != bridged || s2 != unavailable {
		t.Fatal(s1, s2)
	}
	r.expect(r.open(join), unavailable)
	r.expect(r.open(reserve), `{"v":1,"ok":false,"code":"ROOM_TAKEN"}`)
	r.forward(a, x, []byte{0, 255, 1})
	r.forward(x, a, bytes.Repeat([]byte("k"), 64<<10))
	r.finish(x)
	r.closed(a)
	a = r.open(reserve)
	r.expect(a, waiting)
	r.finish(a)
	r.expect(r.open(reserve), waiting)
}

func TestTextAndFrameLimit(t *testing.T) {
	r := start(t, config.Defaults())
	a, b := r.pair()
	r.send(a, websocket.TextMessage, []byte(join))
	r.closed(b)
	r.closed(a)
	a, b = r.pair()
	r.send(b, websocket.BinaryMessage, make([]byte, (64<<10)+1))
	r.closed(b)
	r.closed(a)
}

func TestSessionAndAdmissionLimits(t *testing.T) {
	for _, limit := range []string{"global", "ip", "upgrade-rate", "budget", "bandwidth"} {
		t.Run(limit, func(t *testing.T) {
			c := config.Defaults()
			switch limit {
			case "global":
				c.Connections = 2
			case "ip":
				// Forwarded clients are limited at HTTP admission behind a shared proxy.
				c.TrustProxy, c.Trusted = true, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
				c.IPConnections = 2
			case "upgrade-rate":
				c.ConnectRate = 2
			case "budget":
				c.SessionBytes = 5
			case "bandwidth":
				c.IPBytes = 5
			}
			r := start(t, c)
			a, b := r.pair()
			if limit == "global" || limit == "ip" || limit == "upgrade-rate" {
				d := websocket.Dialer{Subprotocols: []string{subprotocol}}
				extra, resp, err := d.DialContext(t.Context(), r.ws, nil)
				if err == nil {
					extra.Close()
					t.Fatal("overload admitted")
				}
				if resp != nil {
					resp.Body.Close()
				}
				if limit != "global" && (resp == nil || resp.StatusCode != 429) {
					t.Fatal("upgrade status", resp)
				}
				r.forward(a, b, []byte("existing session"))
				return
			}
			r.forward(a, b, []byte("123"))
			r.forward(b, a, []byte("45"))
			r.send(a, websocket.BinaryMessage, []byte("6"))
			r.closed(a)
			r.closed(b)
		})
	}
	c := config.Defaults()
	c.ReserveRate = 1
	r := start(t, c)
	r.expect(r.open(reserve), waiting)
	r.expect(r.open(strings.ReplaceAll(reserve, "654321", "123456")), `{"v":1,"ok":false,"code":"RATE_LIMITED"}`)
}

func (r *relay) incoming(c *websocket.Conn) string {
	r.t.Helper()
	b := r.receive(c, websocket.TextMessage)
	var msg struct {
		Session string `json:"session_id"`
	}
	if err := json.Unmarshal(b, &msg); err != nil {
		r.t.Fatal(err)
	}
	if id, err := base64.RawURLEncoding.Strict().DecodeString(msg.Session); err != nil || len(id) != 32 || string(b) != `{"v":1,"op":"incoming","session_id":"`+msg.Session+`"}` {
		r.t.Fatal("incoming shape")
	}
	return msg.Session
}

func accept(id, token string) string {
	return `{"v":1,"op":"accept","route_id":"` + route + `","register_token":"` + token + `","session_id":"` + id + `"}`
}

func TestRoutingVectors(t *testing.T) {
	r := start(t, config.Defaults())
	r.expect(r.open(dial), unavailable)
	owner := r.open(register)
	r.expect(owner, registered)
	r.expect(r.open(strings.ReplaceAll(register, regToken, wrong)), unavailable)
	r.expect(r.open(strings.ReplaceAll(dial, dialToken, wrong)), unavailable)
	first := r.open(dial)
	id := r.incoming(owner)
	second := r.open(dial)
	id2 := r.incoming(owner)
	if id == id2 {
		t.Fatal("reused incoming ID")
	}
	r.expect(r.open(accept(id, wrong)), unavailable)
	r.expect(r.open(accept(wrong, regToken)), unavailable)
	r.expect(r.open(strings.ReplaceAll(accept(id, regToken), route, wrong)), unavailable)
	target := r.open(accept(id, regToken))
	r.expect(target, bridged)
	r.expect(first, bridged)
	r.expect(r.open(accept(id, regToken)), unavailable)
	target2 := r.open(accept(id2, regToken))
	r.expect(target2, bridged)
	r.expect(second, bridged)
	r.forward(first, target, []byte("one"))
	r.forward(target2, second, []byte("two"))
	pending := r.open(dial)
	r.incoming(owner)
	replacement := r.open(register)
	r.expect(replacement, registered)
	r.closed(owner)
	r.expect(pending, unavailable)
	r.forward(target, first, []byte("still connected"))
	pending = r.open(dial)
	sid := r.incoming(replacement)
	r.finish(replacement)
	r.expect(pending, unavailable)
	r.expect(r.open(dial), unavailable)
	r.expect(r.open(accept(sid, regToken)), unavailable)
	r.forward(second, target2, []byte("survives registration close"))
}

const (
	boxToken   = "X-AstrLink-Box-Token"
	readHeader = "X-AstrLink-Read-Token-Hash"
	reader     = "reader-token"
	writer     = "writer-token"
	readHash   = "ulAFpAz1IS5KwBkBBMwSftqwEylLtxJ5qXWyeoCYLUU"
	boxPath    = "/v1/box/"
)

var createHeaders = map[string]string{"If-None-Match": "*", readHeader: readHash}

type result struct {
	status  int
	headers http.Header
	data    []byte
	err     error
}

func (r *relay) do(method, url, token string, body io.Reader, headers map[string]string) result {
	req, err := http.NewRequestWithContext(r.t.Context(), method, url, body)
	if err != nil {
		return result{err: err}
	}
	if token != "" {
		req.Header.Set(boxToken, token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return result{err: err}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return result{resp.StatusCode, resp.Header, b, err}
}

func (r *relay) box(status int, method, id, token string, body io.Reader, h map[string]string) result {
	r.t.Helper()
	res := r.do(method, r.base+boxPath+id, token, body, h)
	if res.err != nil || res.status != status {
		r.t.Fatalf("%s got %d %v, want %d", method, res.status, res.err, status)
	}
	if got := res.headers.Get("Cache-Control"); got != "no-store, no-transform" {
		r.t.Fatalf("%s %d: Cache-Control = %q", method, status, got)
	}
	return res
}

func TestBoxIdentifiersAndPreconditions(t *testing.T) {
	r := start(t, config.Defaults())
	for _, id := range []string{"", "123", strings.Repeat("a", 63), strings.Repeat("F", 64), strings.Repeat("A", 42), strings.Repeat("B", 43),
		route + "=", route + "/more", route + "?token=secret", route + "?other=x", "%41" + route[1:], route + "/../" + route} {
		r.box(400, "GET", id, reader, nil, nil)
	}
	r.box(428, "PUT", route, writer, nil, nil)
	r.box(400, "PUT", route, writer, nil, map[string]string{"If-None-Match": "*"})
	r.box(400, "PUT", route, writer, nil, map[string]string{"If-None-Match": "*", readHeader: "bad"})
	r.box(400, "PUT", route, writer, nil, map[string]string{"If-None-Match": "*", "If-Match": "*", readHeader: readHash})
	r.box(404, "PUT", route, "", nil, createHeaders)
	r.box(200, "PUT", route, writer, nil, createHeaders)
	r.box(412, "PUT", route, writer, nil, createHeaders)
	r.box(404, "PUT", route, "invalid", nil, createHeaders)
	r.box(405, "POST", route, writer, nil, nil)
	r.box(204, "DELETE", route, writer, nil, nil)
}

func TestBoxAuthAndCAS(t *testing.T) {
	for _, mode := range []string{"memory", "disk"} {
		t.Run(mode, func(t *testing.T) {
			c := config.Defaults()
			c.BoxStore, c.BoxDir, c.MasterKey = mode, t.TempDir(), bytes.Repeat([]byte{9}, 32)
			r := start(t, c)
			id := strings.Repeat("a9", 32)
			payload := []byte{1, 0, 255, 7, 10}
			created := r.box(200, "PUT", id, writer, bytes.NewReader(payload), createHeaders)
			etag := created.headers.Get("ETag")
			if len(etag) != 34 || etag[0] != '"' || etag[33] != '"' {
				t.Fatal("missing strong ETag")
			}
			match := map[string]string{"If-Match": etag}
			for _, token := range []string{reader, writer} {
				for _, method := range []string{"GET", "HEAD"} {
					res := r.box(200, method, id, token, nil, nil)
					if res.headers.Get("ETag") != etag || res.headers.Get("Content-Length") != "5" || res.headers.Get("Content-Type") != "application/octet-stream" {
						t.Fatal("metadata", res.headers)
					}
					if _, err := time.Parse(time.RFC3339Nano, res.headers.Get("X-AstrLink-Box-Expires")); err != nil {
						t.Fatal(err)
					}
					if method == "GET" && !bytes.Equal(res.data, payload) || method == "HEAD" && len(res.data) != 0 {
						t.Fatal("unexpected body")
					}
					r.box(304, method, id, token, nil, map[string]string{"If-None-Match": etag})
				}
			}
			for _, method := range []string{"GET", "HEAD", "DELETE", "PUT"} {
				headers := map[string]string{"If-None-Match": etag}
				if method == "DELETE" || method == "PUT" {
					headers = match
					r.box(404, method, id, reader, nil, headers)
				}
				for _, pair := range [][2]string{{id, "wrong"}, {id, ""}, {route, writer}} {
					got := r.box(404, method, pair[0], pair[1], nil, headers)
					if len(got.data) != 0 || got.headers.Get("ETag") != "" || got.headers.Get("X-AstrLink-Box-Expires") != "" {
						t.Fatal("oracle")
					}
				}
			}
			start := make(chan struct{})
			out := make(chan result, 2)
			for _, value := range []string{"first", "second"} {
				go func() {
					<-start
					out <- r.do("PUT", r.base+boxPath+id, writer, strings.NewReader(value), match)
				}()
			}
			close(start)
			a, b := <-out, <-out
			if a.status == 412 {
				a, b = b, a
			}
			if a.err != nil || b.err != nil || a.status != 200 || b.status != 412 {
				t.Fatal("CAS", a.status, b.status, a.err, b.err)
			}
			newTag := a.headers.Get("ETag")
			res := r.box(200, "GET", id, reader, nil, map[string]string{"If-None-Match": etag})
			if !slices.Contains([]string{"first", "second"}, string(res.data)) || newTag == etag || newTag == "" || res.headers.Get("ETag") != newTag {
				t.Fatal("inconsistent CAS")
			}
			r.box(412, "DELETE", id, writer, nil, match)
			r.box(204, "DELETE", id, writer, nil, map[string]string{"If-Match": newTag})
			r.box(404, "GET", id, reader, nil, nil)
		})
	}
}

func TestBoxHardLimitAndRates(t *testing.T) {
	c := config.Defaults()
	c.StorageBytes = 2 << 20
	r := start(t, c)
	big := bytes.Repeat([]byte{0xff}, (2<<20)+1)
	r.box(413, "PUT", route, writer, bytes.NewReader(big), createHeaders)
	// Hide Content-Length to exercise the streaming read cap too.
	r.box(413, "PUT", route, writer, struct{ io.Reader }{bytes.NewReader(big)}, createHeaders)
	r.box(404, "HEAD", route, reader, nil, nil)
	r.box(200, "PUT", route, writer, bytes.NewReader(big[1:]), createHeaders)
	r.box(507, "PUT", wrong, writer, strings.NewReader("x"), createHeaders)
	got := r.box(200, "GET", route, reader, nil, nil)
	if !bytes.Equal(got.data, big[1:]) {
		t.Fatal("quota displaced existing snapshot")
	}
	for _, ip := range []bool{false, true} {
		c := config.Defaults()
		id := route
		if ip {
			c.PutRate = 1
			id = wrong
		} else {
			c.MailboxRate = 1
		}
		r := start(t, c)
		created := r.box(200, "PUT", route, writer, nil, createHeaders)
		if ip {
			r.box(429, "PUT", id, writer, nil, createHeaders)
		} else {
			r.box(429, "PUT", id, writer, nil, map[string]string{"If-Match": created.headers.Get("ETag")})
		}
	}
}

func TestAggregateMetrics(t *testing.T) {
	r := start(t, config.Defaults())
	r.box(200, "PUT", route, writer, strings.NewReader("opaque"), createHeaders)
	owner := r.open(register)
	r.expect(owner, registered)
	a, b := r.pair()
	r.forward(a, b, []byte("opaque"))
	r.expect(r.open(join), unavailable)
	res := r.do("GET", r.metrics, "", nil, nil)
	if res.status != 200 || res.err != nil {
		t.Fatal(res.status, res.err)
	}
	body := string(res.data)
	for _, secret := range []string{route, writer, reader, regToken, dialHash, "654321", "127.0.0.1", "opaque"} {
		if strings.Contains(body, secret) {
			t.Fatal("sensitive metric")
		}
	}
	for _, want := range []string{"astrlink_boxes 1", "astrlink_box_bytes 6", "astrlink_active_bridges 1", "astrlink_bridged_sessions_total 1", "astrlink_unavailable_total 1"} {
		if !strings.Contains(body, want+"\n") {
			t.Fatal("missing metric", want, body)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		var name string
		var value uint64
		if n, err := fmt.Sscan(line, &name, &value); err != nil || n != 2 || strings.ContainsAny(name, "{}") {
			t.Fatal("unexpected metric shape", line)
		}
	}
}

func TestStrictBoxHeaders(t *testing.T) {
	r := start(t, config.Defaults())
	tag := r.box(200, "PUT", route, writer, nil, createHeaders).headers.Get("ETag")
	for _, bad := range []string{"unquoted", `"missing`, `W/"weak"`, `"one", "two"`, `"not valid"`, ""} {
		for _, method := range []string{"PUT", "DELETE"} {
			r.box(400, method, route, writer, nil, map[string]string{"If-Match": bad})
		}
		for _, method := range []string{"HEAD", "GET"} {
			r.box(400, method, route, reader, nil, map[string]string{"If-None-Match": bad})
		}
	}
	for _, method := range []string{"GET", "HEAD", "DELETE", "PUT"} {
		r.box(400, method, route, writer, nil, map[string]string{"If-Match": tag, "If-None-Match": tag})
	}
	r.box(412, "DELETE", route, writer, nil, map[string]string{"If-Match": `"stale"`})
	r.box(412, "PUT", route, writer, nil, map[string]string{"If-Match": `"stale"`})
	r.box(200, "GET", route, reader, nil, map[string]string{"If-None-Match": `"stale"`})
	r.box(304, "HEAD", route, reader, nil, map[string]string{"If-None-Match": tag})
}

func TestBoxDuplicateHeaders(t *testing.T) {
	r := start(t, config.Defaults())
	tag := r.box(200, "PUT", route, writer, nil, createHeaders).headers.Get("ETag")
	headers := []struct{ name, value string }{
		{"If-Match", tag}, {"If-None-Match", "*"}, {readHeader, readHash}, {boxToken, writer},
	}
	for _, method := range []string{"HEAD", "GET", "PUT", "DELETE"} {
		for _, header := range headers {
			t.Run(method+"/"+header.name, func(t *testing.T) {
				create := method == "PUT" && header.name != "If-Match"
				id := route
				if create {
					id = wrong // Use a free mailbox for creation.
				}
				req, err := http.NewRequestWithContext(t.Context(), method, r.base+boxPath+id, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set(boxToken, writer)
				if create {
					for k, v := range createHeaders {
						req.Header.Set(k, v)
					}
				}
				req.Header.Set(header.name, header.value)
				req.Header.Add(header.name, header.value)
				resp, err := r.client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusBadRequest {
					t.Fatalf("got %d, want 400", resp.StatusCode)
				}
			})
		}
	}
	r.box(304, "HEAD", route, reader, nil, map[string]string{"If-None-Match": tag})
	r.box(404, "HEAD", wrong, reader, nil, nil)
}

func TestBoxRateSeparation(t *testing.T) {
	c := config.Defaults()
	c.MailboxRate, c.ReadRate, c.DeleteRate = 2, 2, 1
	r := start(t, c)
	tag := r.box(200, "PUT", route, writer, nil, createHeaders).headers.Get("ETag")
	match := map[string]string{"If-Match": tag}
	for range 3 {
		r.box(404, "PUT", route, "incorrect", nil, match)
	}
	r.box(400, "PUT", route, writer, nil, map[string]string{"If-None-Match": "*"})
	r.box(200, "PUT", route, writer, nil, match)
	r.box(200, "HEAD", route, reader, nil, nil)
	r.box(200, "GET", route, reader, nil, nil)
	r.box(429, "GET", route, reader, nil, nil)
	r.box(404, "DELETE", route, reader, nil, nil)
	r.box(429, "DELETE", route, writer, nil, nil)
	c.PutRate = 1
	r = start(t, c)
	r.box(404, "PUT", route, "wrong", nil, match)
	r.box(429, "PUT", route, writer, nil, createHeaders)
}

func TestSharedBandwidth(t *testing.T) {
	c := config.Defaults()
	c.IPBytes = 6
	r := start(t, c)
	r.box(200, "PUT", route, writer, strings.NewReader("abc"), createHeaders)
	r.box(200, "HEAD", route, reader, nil, nil)
	r.box(304, "GET", route, reader, nil, map[string]string{"If-None-Match": "*"})
	r.box(200, "GET", route, reader, nil, nil)
	r.box(429, "GET", route, reader, nil, nil)
	r.box(429, "PUT", wrong, writer, struct{ io.Reader }{strings.NewReader("x")}, createHeaders)
	r.box(404, "HEAD", wrong, reader, nil, nil)
}
