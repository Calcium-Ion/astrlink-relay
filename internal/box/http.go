package box

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Calcium-Ion/astrlink-relay/internal/crypto"
	"github.com/Calcium-Ion/astrlink-relay/internal/limits"
)

const (
	Path         = "/v1/box/"
	CacheControl = "no-store, no-transform"
	tokenHeader  = "X-AstrLink-Box-Token"
	readerHeader = "X-AstrLink-Read-Token-Hash"
)

var (
	hexID      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	validToken = regexp.MustCompile(`^[!-~]{1,256}$`)
)

type Handler struct {
	Store    *Store
	Limits   *limits.Limiter
	MaxBytes int
}

func (h *Handler) fail(w http.ResponseWriter, status int) {
	m := h.Store.stats
	switch status {
	case http.StatusNotFound:
		w.Header().Set("Connection", "close")
		m.Unavailable.Add(1)
	case http.StatusInsufficientStorage, http.StatusTooManyRequests:
		m.Rejected.Add(1)
	case http.StatusInternalServerError:
		m.StorageErrors.Add(1)
	default:
		m.Invalid.Add(1)
	}
	w.WriteHeader(status)
}

func (h *Handler) storeError(w http.ResponseWriter, err error) {
	switch err {
	case errHidden:
		h.fail(w, http.StatusNotFound)
	case errConflict:
		h.fail(w, http.StatusPreconditionFailed)
	case errBandwidth:
		h.fail(w, http.StatusTooManyRequests)
	case errFull:
		h.fail(w, http.StatusInsufficientStorage)
	default:
		h.fail(w, http.StatusInternalServerError)
	}
}

func (h *Handler) putError(w http.ResponseWriter, ticket *limits.PutTicket, err error) {
	if err == errMailboxRate {
		ticket.Refund()
		h.fail(w, http.StatusTooManyRequests)
		return
	}
	h.storeError(w, err)
}

// v1 accepts one strong entity tag, never a weak tag or a list.
func strongTag(s string) bool {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		if b := s[i]; b < 0x21 || b == '"' || b == 0x7f {
			return false
		}
	}
	return true
}

func checkHeaders(r *http.Request) (match, none string, status int) {
	tokens := r.Header.Values(tokenHeader)
	ifMatch := r.Header.Values("If-Match")
	ifNoneMatch := r.Header.Values("If-None-Match")
	if len(tokens) > 1 || len(r.Header.Values(readerHeader)) > 1 || len(ifMatch) > 1 || len(ifNoneMatch) > 1 {
		return "", "", http.StatusBadRequest
	}
	if len(tokens) == 0 || !validToken.MatchString(tokens[0]) {
		return "", "", http.StatusNotFound
	}
	if len(ifMatch) == 1 {
		match = ifMatch[0]
		if len(ifNoneMatch) != 0 || !strongTag(match) {
			return "", "", http.StatusBadRequest
		}
	} else if len(ifNoneMatch) == 1 {
		none = ifNoneMatch[0]
		if none != "*" && !strongTag(none) {
			return "", "", http.StatusBadRequest
		}
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if match != "" {
			return "", "", http.StatusBadRequest
		}
	case http.MethodPut:
		if match == "" && none == "" {
			return "", "", http.StatusPreconditionRequired
		}
		if none != "" && none != "*" {
			return "", "", http.StatusBadRequest
		}
	case http.MethodDelete:
		if none != "" {
			return "", "", http.StatusBadRequest
		}
	}
	return match, none, 0
}

type upload struct {
	io.Reader
	limits *limits.Limiter
	ip     netip.Addr
}

func (u upload) Read(p []byte) (int, error) {
	n, err := u.Reader.Read(p)
	if n > 0 && !u.limits.Send(u.ip, int64(n)) {
		return 0, errBandwidth
	}
	return n, err
}

func (h *Handler) Serve(w http.ResponseWriter, r *http.Request, ip netip.Addr) {
	w.Header().Set("Cache-Control", CacheControl)
	var ticket *limits.PutTicket
	if r.Method == http.MethodPut {
		ticket = h.Limits.PutIP(ip)
		if ticket == nil {
			h.fail(w, http.StatusTooManyRequests)
			return
		}
	}
	id := strings.TrimPrefix(r.URL.Path, Path)
	_, raw := crypto.Decode32(id)
	if (!raw && !hexID.MatchString(id)) || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		h.fail(w, http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !h.Limits.Read(ip) {
			h.fail(w, http.StatusTooManyRequests)
			return
		}
	case http.MethodDelete:
		if !h.Limits.Delete(ip) {
			h.fail(w, http.StatusTooManyRequests)
			return
		}
	}
	match, none, status := checkHeaders(r)
	if status != 0 {
		h.fail(w, status)
		return
	}
	token := crypto.Digest([]byte(r.Header.Get(tokenHeader)))
	r.Header.Del(tokenHeader)
	key := h.Store.keys.StorageKey(id)
	switch r.Method {
	case http.MethodHead, http.MethodGet:
		head := r.Method == http.MethodHead
		e, data, err := h.Store.get(key, token, head, none, func(n int64) bool { return h.Limits.Send(ip, n) })
		if err != nil {
			h.storeError(w, err)
			return
		}
		w.Header().Set("ETag", e.etag())
		w.Header().Set("X-AstrLink-Box-Expires", time.Unix(0, e.Expires).UTC().Format(time.RFC3339Nano))
		if none == e.etag() || none == "*" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(e.size, 10))
		w.WriteHeader(http.StatusOK)
		if !head {
			if _, err := w.Write(data); err != nil {
				h.Store.stats.WriteErrors.Add(1)
			}
		}
	case http.MethodPut:
		if r.ContentLength > int64(h.MaxBytes) {
			h.fail(w, http.StatusRequestEntityTooLarge)
			return
		}
		c := condition{token: token, match: match, create: none == "*", quota: h.Limits}
		if c.create {
			reader, ok := crypto.Decode32(r.Header.Get(readerHeader))
			if !ok || token.Matches(reader) {
				h.fail(w, http.StatusBadRequest)
				return
			}
			c.reader = reader
		} else if len(r.Header.Values(readerHeader)) != 0 {
			h.fail(w, http.StatusBadRequest)
			return
		}
		if err := h.Store.preflight(key, c); err != nil {
			h.putError(w, ticket, err)
			return
		}
		body, err := io.ReadAll(upload{http.MaxBytesReader(w, r.Body, int64(h.MaxBytes)), h.Limits, ip})
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.Is(err, errBandwidth) {
				h.storeError(w, err)
			} else if errors.As(err, &tooBig) {
				h.fail(w, http.StatusRequestEntityTooLarge)
			} else {
				h.fail(w, http.StatusBadRequest)
			}
			return
		}
		e, err := h.Store.put(r.Context(), key, c, body)
		if err != nil {
			h.putError(w, ticket, err)
			return
		}
		w.Header().Set("ETag", e.etag())
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		if err := h.Store.delete(r.Context(), key, token, match); err != nil {
			h.storeError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "HEAD, GET, PUT, DELETE")
		h.fail(w, http.StatusMethodNotAllowed)
	}
}
