package metrics

import (
	"net/http/httptest"
	"testing"
)

func TestExposition(t *testing.T) {
	var m Metrics
	m.Tunnels.Store(3)
	m.Bridges.Store(1)
	m.Sessions.Store(54)
	m.Bytes.Store(98765)
	m.Boxes.Store(4)
	m.BoxBytes.Store(4096)
	m.Rejected.Store(7)
	m.Invalid.Store(8)
	m.Unavailable.Store(9)
	m.StorageErrors.Store(10)
	m.WriteErrors.Store(11)
	const expected = `astrlink_active_tunnels 3
astrlink_active_bridges 1
astrlink_bridged_sessions_total 54
astrlink_bytes_relayed_total 98765
astrlink_boxes 4
astrlink_box_bytes 4096
astrlink_rejected_total 7
astrlink_invalid_total 8
astrlink_unavailable_total 9
astrlink_storage_errors_total 10
astrlink_write_errors_total 11
`
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.Header.Set("X-Forwarded-For", "192.0.2.10")
	r.Header.Set("X-AstrLink-Box-Token", "private")
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != expected || w.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatal("unexpected metric schema or request-dependent output")
	}
	for _, path := range []string{"/metrics?token=x", "/metrics?", "/metri%63s", "/v1/tunnel", "/healthz"} {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 404 || w.Body.Len() != 0 || w.Header().Get("Connection") != "close" {
			t.Fatal("metrics dispatch", path)
		}
	}
}
