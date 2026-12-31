// Package metrics exports only fixed, aggregate counters and gauges.
package metrics

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

type Metrics struct {
	Tunnels, Bridges, Boxes, BoxBytes                                           atomic.Int64
	Sessions, Bytes, Rejected, Invalid, Unavailable, StorageErrors, WriteErrors atomic.Uint64
}

func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/metrics" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, `astrlink_active_tunnels %d
astrlink_active_bridges %d
astrlink_bridged_sessions_total %d
astrlink_bytes_relayed_total %d
astrlink_boxes %d
astrlink_box_bytes %d
astrlink_rejected_total %d
astrlink_invalid_total %d
astrlink_unavailable_total %d
astrlink_storage_errors_total %d
astrlink_write_errors_total %d
`, m.Tunnels.Load(), m.Bridges.Load(), m.Sessions.Load(), m.Bytes.Load(), m.Boxes.Load(), m.BoxBytes.Load(),
		m.Rejected.Load(), m.Invalid.Load(), m.Unavailable.Load(), m.StorageErrors.Load(), m.WriteErrors.Load())
}
