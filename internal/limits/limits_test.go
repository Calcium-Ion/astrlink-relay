package limits

import (
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
)

func TestTrustBoundary(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[::ffff:198.51.100.1]:8888"
	r.Header.Add("X-Forwarded-For", "192.0.2.1, 192.0.2.2")
	r.Header.Add("X-Forwarded-For", "198.51.100.3")
	trusted := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	if ClientIP(r, nil).String() != "198.51.100.1" || ClientIP(r, trusted).String() != "192.0.2.2" {
		t.Fatal("untrusted forwarding chain")
	}
	r.Header.Set("X-Forwarded-For", "192.0.2.1, invalid")
	if ClientIP(r, trusted).String() != "198.51.100.1" {
		t.Fatal("invalid hop")
	}
}

func TestWindowsAndConcurrency(t *testing.T) {
	c := config.Defaults()
	c.Connections, c.IPConnections, c.ConnectRate = 2, 1, 1
	c.BoxConcurrency = 1
	c.ReserveRate, c.PutRate, c.MailboxRate, c.IPBytes = 1, 1, 1, 10
	l := New(c.Limits)
	now := time.Unix(1, 0)
	l.now = func() time.Time { return now }
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	if !l.Acquire(a, true) || l.Acquire(a, false) || !l.Acquire(b, false) || l.Acquire(netip.MustParseAddr("::3"), true) {
		t.Fatal("concurrency")
	}
	l.Release(a, true)
	if l.Acquire(a, false) || l.Acquire(a, true) || !l.Reserve(a) || l.Reserve(a) || !l.Send(a, 10) || l.Send(a, 1) {
		t.Fatal("tunnel rates")
	}
	ticket := l.PutIP(a)
	if ticket == nil || !l.PutMailbox("box") || l.PutIP(a) != nil || l.PutMailbox("box") {
		t.Fatal("box rates")
	}
	now = now.Add(time.Minute)
	l.Sweep()
	if len(l.ips) != 1 || l.ips[b] == nil || len(l.boxes) != 0 || l.Acquire(b, true) || !l.Acquire(a, true) || !l.Send(a, 10) || l.PutIP(a) == nil || !l.PutMailbox("box") {
		t.Fatal("rotation")
	}
	l.Release(a, true)
	l.Release(b, false)
	if len(l.conns) != 0 || l.active != 0 || l.boxActive != 0 {
		t.Fatal("leaked connection")
	}
}

func TestBucketAdmissionAndMailboxIsolation(t *testing.T) {
	c := config.Defaults()
	c.IPBoxConcurrency, c.BoxConcurrency = 1, 2
	c.IPConnections, c.ReserveRate, c.ReadRate, c.DeleteRate, c.IPBytes = 2, 1, 1, 1, 5
	for _, pair := range [][2]string{{"2001:db8:1:2::1", "2001:db8:1:2:ffff::1"}, {"::ffff:192.0.2.10", "192.0.2.10"}} {
		l := New(c.Limits)
		a, b := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
		other := netip.MustParseAddr("2001:db8:1:3::1")
		if !l.Acquire(a, false) || l.Acquire(b, false) || !l.Acquire(other, false) || !l.Acquire(b, true) || l.Acquire(a, true) {
			t.Fatal("admission", pair)
		}
		if !l.Reserve(a) || l.Reserve(b) || !l.Read(a) || l.Read(b) || !l.Delete(b) || l.Delete(a) || !l.Send(a, 5) || l.Send(b, 1) {
			t.Fatal("split quota", pair)
		}
		l.Release(a, false)
		l.Release(b, true)
		l.Release(other, false)
		if !l.Acquire(b, false) {
			t.Fatal("slot not returned")
		}
		l.Release(b, false)
	}
}

func TestActiveWindowAndEviction(t *testing.T) {
	c := config.Defaults()
	c.IPBytes = 1
	l := New(c.Limits)
	now := time.Unix(1, 0)
	l.now = func() time.Time { return now }
	ip := netip.MustParseAddr("2001:db8::42")
	if !l.Acquire(ip, true) || !l.Send(ip, 1) {
		t.Fatal("admit")
	}
	now = now.Add(time.Minute)
	l.Sweep()
	addr := netip.MustParseAddr("198.18.0.0") // 198.18.0.0/15 accommodates the full test window.
	for range maxSources + 10 {
		if !l.Read(addr) {
			t.Fatal("idle eviction", addr)
		}
		addr = addr.Next()
	}
	if len(l.ips) != maxSources || l.idle.Len() != maxSources-1 || !l.Send(ip, 1) || l.Send(ip, 1) {
		t.Fatal("active quota lost")
	}
	l.Release(ip, true)
	now = now.Add(time.Minute)
	l.Sweep()
	if len(l.ips) != 0 || l.idle.Len() != 0 {
		t.Fatal("idle retention")
	}
}

func TestPutTicketIsolation(t *testing.T) {
	c := config.Defaults()
	c.PutRate, c.MailboxRate = 1, 1
	l := New(c.Limits)
	now := time.Unix(1, 0)
	l.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.1")
	first := l.PutIP(ip)
	if first == nil || l.PutIP(ip) != nil || !l.PutMailbox("full") || l.PutMailbox("full") {
		t.Fatal("limit")
	}
	first.Refund()
	first.Refund()
	if l.ips[ip].puts != 0 {
		t.Fatal("rejected PUT charged")
	}
	second := l.PutIP(ip)
	if second == nil || !l.PutMailbox("other") {
		t.Fatal("independent mailbox starved")
	}
	now = now.Add(time.Minute)
	next := l.PutIP(ip)
	second.Refund()
	if next == nil || l.ips[ip].puts != 1 {
		t.Fatal("ticket crossed window")
	}
	if l.PutIP(ip) != nil || l.ips[ip].puts != 1 {
		t.Fatal("commit accounting")
	}
}

func TestMailboxWindowEvictsLeastRecentlyUsed(t *testing.T) {
	c := config.Defaults()
	c.MailboxRate = 2
	l := New(c.Limits)
	now := time.Unix(1, 0)
	l.now = func() time.Time { return now }
	if !l.CanCreateMailbox("probe") || len(l.boxes) != 0 || l.boxOrder.Len() != 0 {
		t.Fatal("uncommitted name allocated a counter")
	}
	for i := range maxSources {
		if !l.PutMailbox(strconv.Itoa(i)) {
			t.Fatal("rejected before capacity", i)
		}
	}
	if !l.CanCreateMailbox("unknown") || !l.CanCreateMailbox("1") || len(l.boxes) != maxSources || l.boxOrder.Len() != maxSources {
		t.Fatal("create checks changed mailbox table")
	}
	if !l.PutMailbox("0") || !l.PutMailbox("new") {
		t.Fatal("full table rejected a new mailbox")
	}
	if len(l.boxes) != maxSources || l.boxOrder.Len() != maxSources {
		t.Fatal("unbounded table", len(l.boxes))
	}
	if _, ok := l.boxes["1"]; ok {
		t.Fatal("least recent entry retained")
	}
	if l.PutMailbox("0") {
		t.Fatal("recently used counter reset")
	}
	if !l.PutMailbox("1") {
		t.Fatal("evicted mailbox could not re-enter")
	}
	now = now.Add(time.Minute)
	l.Sweep()
	if len(l.boxes) != 0 || l.boxOrder.Len() != 0 || !l.PutMailbox("0") {
		t.Fatal("rotation retained mailbox state")
	}
}
