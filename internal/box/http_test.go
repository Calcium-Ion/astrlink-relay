package box

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/limits"
)

const readHash = "ulAFpAz1IS5KwBkBBMwSftqwEylLtxJ5qXWyeoCYLUU"

func testHandler(t *testing.T, c config.Config) *Handler {
	t.Helper()
	return &Handler{Store: newStore(t, c, time.Now), Limits: limits.New(c.Limits), MaxBytes: c.BoxBytes}
}

func putRequest(t *testing.T, id int, match string, body io.Reader) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), "PUT", fmt.Sprintf("%s%064x", Path, id), body)
	r.Header.Set(tokenHeader, "writer")
	if match == "" {
		r.Header.Set("If-None-Match", "*")
		r.Header.Set(readerHeader, readHash)
	} else {
		r.Header.Set("If-Match", match)
	}
	return r
}

func serveStatus(t *testing.T, h *Handler, ip netip.Addr, r *http.Request, want int) string {
	t.Helper()
	w := httptest.NewRecorder()
	h.Serve(w, r, ip)
	if w.Code != want {
		t.Fatalf("got status %d, want %d", w.Code, want)
	}
	headers := w.Result().Header
	if got := headers.Get("Cache-Control"); got != "no-store, no-transform" {
		t.Fatalf("%s %d: Cache-Control = %q", r.Method, w.Code, got)
	}
	return headers.Get("ETag")
}

func TestBoxCacheControl(t *testing.T) {
	h := testHandler(t, config.Defaults())
	ip := netip.IPv4Unspecified()
	create := putRequest(t, 0, "", strings.NewReader("data"))
	tag := serveStatus(t, h, ip, create, http.StatusOK)
	request := func(method, token, condition string, status int) {
		r := httptest.NewRequestWithContext(t.Context(), method, create.URL.Path, nil)
		r.Header.Set(tokenHeader, token)
		if condition != "" {
			r.Header.Set("If-None-Match", condition)
		}
		serveStatus(t, h, ip, r, status)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		request(method, "reader-token", "", http.StatusOK)
		request(method, "reader-token", tag, http.StatusNotModified)
	}
	request(http.MethodDelete, "writer", "", http.StatusNoContent)
	request(http.MethodGet, "reader-token", "", http.StatusNotFound)
}

func TestDuplicateHeadersBeforeTokenValidation(t *testing.T) {
	h := testHandler(t, config.Defaults())
	for _, method := range []string{"HEAD", "GET", "PUT", "DELETE"} {
		for _, header := range []string{"If-Match", "If-None-Match", readerHeader, tokenHeader} {
			t.Run(method+"/"+header, func(t *testing.T) {
				r := httptest.NewRequestWithContext(t.Context(), method, Path+strings.Repeat("a", 64), nil)
				r.Header.Add(header, "")
				r.Header.Add(header, "")
				serveStatus(t, h, netip.IPv4Unspecified(), r, http.StatusBadRequest)
			})
		}
	}
}

func TestFailedChunkedCreatesChargeOnlySource(t *testing.T) {
	c := config.Defaults()
	c.PutRate, c.MailboxRate = 2, 1
	h := testHandler(t, c)
	ip := netip.MustParseAddr("192.0.2.1")
	// Parse actual chunked HTTP bodies so the upload reader sees a broken
	// chunk header and a truncated chunk, both after successful preflight.
	for id, chunks := range []string{"invalid\r\n", "8\r\nshort"} {
		wire := fmt.Sprintf("PUT %s%064x HTTP/1.1\r\nHost: relay\r\nTransfer-Encoding: chunked\r\nIf-None-Match: *\r\n%s: writer\r\n%s: %s\r\n\r\n%s", Path, id, tokenHeader, readerHeader, readHash, chunks)
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
		if err != nil {
			t.Fatal(err)
		}
		serveStatus(t, h, ip, r.WithContext(t.Context()), 400)
		r.Body.Close()
	}
	serveStatus(t, h, ip, putRequest(t, 2, "", nil), 429)
	if h.Store.stats.Boxes.Load() != 0 {
		t.Fatal("failed upload created a mailbox")
	}
	// With a one-PUT mailbox limit, any charge against either probed name
	// would reject its legitimate creation by a different source.
	for id := range 2 {
		serveStatus(t, h, ip.Next(), putRequest(t, id, "", nil), 200)
	}
}

type onRead func([]byte) (int, error)

func (f onRead) Read(b []byte) (int, error) { return f(b) }

func TestStalePutAlwaysChargesSource(t *testing.T) {
	for _, phase := range []string{"preflight", "commit"} {
		t.Run(phase, func(t *testing.T) {
			c := config.Defaults()
			c.PutRate = 1
			h := testHandler(t, c)
			source := netip.MustParseAddr("192.0.2.1")
			tag := serveStatus(t, h, source.Next(), putRequest(t, 0, "", nil), 200)
			// The first body read is the barrier between the two CAS checks.
			win := func() { serveStatus(t, h, source.Next().Next(), putRequest(t, 0, tag, nil), 200) }
			if phase == "preflight" {
				win()
			}
			read := false
			loser := putRequest(t, 0, tag, onRead(func([]byte) (int, error) {
				read = true
				win()
				return 0, io.EOF
			}))
			serveStatus(t, h, source, loser, 412)
			if read != (phase == "commit") {
				t.Fatal("conflict at wrong CAS check")
			}
			serveStatus(t, h, source, putRequest(t, 1, "", nil), 429)
		})
	}
}

func TestPutRefundOnlyForMailboxThrottle(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		name   string
		status int
	}{
		{"invalid", 400}, {"length", 413}, {"stream", 413}, {"storage", 507}, {"bandwidth", 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config.Defaults()
			c.PutRate, c.MailboxRate, c.BoxBytes = 1, 1, 4
			if tc.name == "storage" {
				c.StorageBytes = 1
			}
			if tc.name == "bandwidth" {
				c.IPBytes = 1
			}
			h := testHandler(t, c)
			r := putRequest(t, 0, "", strings.NewReader("body"))
			switch tc.name {
			case "invalid":
				r.URL.RawQuery = "invalid"
			case "length":
				r = putRequest(t, 0, "", strings.NewReader("large"))
			case "stream":
				r = putRequest(t, 0, "", struct{ io.Reader }{strings.NewReader("large")})
			}
			serveStatus(t, h, ip, r, tc.status)
			serveStatus(t, h, ip, putRequest(t, 1, "", nil), 429)
			serveStatus(t, h, ip.Next(), putRequest(t, 0, "", nil), 200)
		})
	}
	c := config.Defaults()
	c.PutRate, c.MailboxRate = 1, 1
	h := testHandler(t, c)
	tag := serveStatus(t, h, ip.Next(), putRequest(t, 0, "", nil), 200)
	serveStatus(t, h, ip, putRequest(t, 0, tag, nil), 429)
	serveStatus(t, h, ip, putRequest(t, 1, "", nil), 200)
	serveStatus(t, h, ip, putRequest(t, 2, "", nil), 429)
}

func TestRecreateChecksMailboxQuotaAtCommit(t *testing.T) {
	c := config.Defaults()
	c.PutRate, c.MailboxRate = 1, 1
	h := testHandler(t, c)
	ip := netip.MustParseAddr("192.0.2.1")
	// A second client creates and deletes the name while the first client
	// is uploading. The successful create still counts for this minute.
	r := putRequest(t, 0, "", onRead(func([]byte) (int, error) {
		create := putRequest(t, 0, "", nil)
		serveStatus(t, h, ip.Next(), create, 200)
		del := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, create.URL.Path, nil)
		del.Header.Set(tokenHeader, "writer")
		serveStatus(t, h, ip.Next(), del, 204)
		return 0, io.EOF
	}))
	serveStatus(t, h, ip, r, 429)
	serveStatus(t, h, ip, putRequest(t, 0, "", nil), 429)
	serveStatus(t, h, ip, putRequest(t, 1, "", nil), 200)
}

// A backend may fail before the rename or during the following directory sync.
type failingWrite struct {
	backend
	afterCommit bool
}

func (b failingWrite) write(ctx context.Context, key string, m metadata, data []byte) (bool, error) {
	if !b.afterCommit {
		return false, io.ErrShortWrite
	}
	committed, err := b.backend.write(ctx, key, m, data)
	if err != nil {
		return committed, err
	}
	return committed, io.ErrShortWrite
}

func TestCreateRateFollowsBackendCommit(t *testing.T) {
	for _, afterCommit := range []bool{false, true} {
		t.Run(fmt.Sprintf("afterCommit=%t", afterCommit), func(t *testing.T) {
			c := diskConfig(t)
			c.PutRate, c.MailboxRate = 1, 1
			h := testHandler(t, c)
			ip := netip.MustParseAddr("192.0.2.1")
			files := h.Store.files
			h.Store.files = failingWrite{files, afterCommit}
			r := putRequest(t, 0, "", nil)
			serveStatus(t, h, ip, r, 500)
			h.Store.files = files
			serveStatus(t, h, ip, putRequest(t, 1, "", nil), 429)
			if afterCommit {
				head := httptest.NewRequestWithContext(t.Context(), http.MethodHead, r.URL.Path, nil)
				head.Header.Set(tokenHeader, "writer")
				tag := serveStatus(t, h, ip.Next(), head, 200)
				serveStatus(t, h, ip.Next(), putRequest(t, 0, tag, nil), 429)
			} else {
				serveStatus(t, h, ip.Next(), putRequest(t, 0, "", nil), 200)
			}
		})
	}
}
