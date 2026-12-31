package box

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/crypto"
	"github.com/Calcium-Ion/astrlink-relay/internal/metrics"
)

func records(dir string) ([]os.DirEntry, error) {
	files, err := os.ReadDir(dir)
	if len(files) > 0 && files[0].Name() == ".lock" {
		files = files[1:]
	}
	return files, err
}

func diskConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.Defaults()
	c.BoxStore, c.BoxDir, c.MasterKey = "disk", t.TempDir(), bytes.Repeat([]byte{1}, 32)
	return c
}

func createCondition() condition {
	return condition{create: true, token: crypto.Digest([]byte("write-token")), reader: crypto.Digest([]byte("read-token"))}
}

func newStore(t *testing.T, c config.Config, now func() time.Time) *Store {
	t.Helper()
	s, err := New(c, &metrics.Metrics{}, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestDiskConfidentialityAndRecovery(t *testing.T) {
	c := diskConfig(t)
	s := newStore(t, c, time.Now)
	id := strings.Repeat("ab", 32)
	key := s.keys.StorageKey(id)
	body := []byte("opaque client ciphertext")
	auth := createCondition()
	e, err := s.put(t.Context(), key, auth, body)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(c.BoxDir, key+".box")
	check := func(expected []byte, version string) []byte {
		t.Helper()
		files, err := records(c.BoxDir)
		if err != nil || len(files) != 1 || files[0].Name() != key+".box" || strings.Contains(files[0].Name(), id) {
			t.Fatal("exposed name or history", err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			t.Fatalf("unexpected file permissions: %04o", info.Mode().Perm())
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range [][]byte{[]byte(id), expected, []byte("read-token"), []byte("write-token"), auth.token[:], auth.reader[:], e.Version[:]} {
			if bytes.Contains(raw, b) {
				t.Fatal("exposed metadata, credential or body")
			}
		}
		plain, err := s.keys.Open(key, raw)
		if err != nil || !bytes.HasSuffix(plain, expected) || bytes.Contains(plain, []byte("write-token")) || bytes.Contains(plain, []byte("read-token")) ||
			!bytes.Contains(plain, auth.token[:]) || !bytes.Contains(plain, auth.reader[:]) {
			t.Fatal("invalid sealed metadata")
		}
		e, b, err := s.get(key, auth.reader, false, "", nil)
		if err != nil || e.etag() != version || !bytes.Equal(b, expected) {
			t.Fatal("restore", err)
		}
		return raw
	}
	first := check(body, e.etag())
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, key := range [][]byte{nil, bytes.Repeat([]byte{2}, 32)} {
		bad := c
		bad.MasterKey = key
		if _, err := New(bad, &metrics.Metrics{}, time.Now); err == nil {
			t.Fatal("opened without correct master key")
		}
	}
	// A crash before rename can leave a partial file alongside the committed object.
	if err := os.WriteFile(filepath.Join(c.BoxDir, ".relay-123"), first[:10], 0600); err != nil {
		t.Fatal(err)
	}
	s = newStore(t, c, time.Now)
	check(body, e.etag())
	replacement := []byte("second opaque snapshot")
	next, err := s.put(t.Context(), key, condition{token: auth.token, match: e.etag()}, replacement)
	if err != nil || next.etag() == e.etag() {
		t.Fatal("overwrite", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = newStore(t, c, time.Now)
	second := check(replacement, next.etag())
	if bytes.Equal(first[1:13], second[1:13]) {
		t.Fatal("reused nonce")
	}
	// An intact older ciphertext must not be returned under a newer ETag.
	if err := os.WriteFile(path, first, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.get(key, auth.token, false, "", nil); !errors.Is(err, errRecord) {
		t.Fatal("stale record accepted")
	}
	second[len(second)-1] ^= 1
	if err := os.WriteFile(path, second, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(c, &metrics.Metrics{}, time.Now); err == nil {
		t.Fatal("corruption accepted")
	}
}

func TestTTLAndQuota(t *testing.T) {
	for _, c := range []config.Config{config.Defaults(), diskConfig(t)} {
		t.Run(c.BoxStore, func(t *testing.T) {
			c.BoxTTL, c.ReapInterval, c.StorageBytes, c.MaxBoxes = time.Minute, time.Second, 4, 2
			now := time.Unix(1, 0)
			s := newStore(t, c, func() time.Time { return now })
			key := s.keys.StorageKey("a")
			auth := createCondition()
			e, err := s.put(t.Context(), key, auth, []byte("full"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.put(t.Context(), s.keys.StorageKey("b"), auth, []byte("x")); err != errFull {
				t.Fatal("accepted over capacity")
			}
			if _, err := s.put(t.Context(), key, condition{token: auth.token, match: e.etag()}, []byte("large")); err != errFull {
				t.Fatal("oversized replacement")
			}
			now = now.Add(30 * time.Second)
			next, err := s.put(t.Context(), key, condition{token: auth.token, match: e.etag()}, []byte("new"))
			if err != nil || next.Expires != now.Add(time.Minute).UnixNano() {
				t.Fatal("refresh", err)
			}
			if _, err := s.put(t.Context(), s.keys.StorageKey("b"), auth, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := s.put(t.Context(), s.keys.StorageKey("c"), auth, nil); err != errFull {
				t.Fatal("unbounded empty objects")
			}
			now = now.Add(30 * time.Second)
			s.reap(t.Context())
			if _, b, err := s.get(key, auth.reader, false, "", nil); err != nil || string(b) != "new" || s.stats.BoxBytes.Load() != 3 {
				t.Fatal("premature expiry", err)
			}
			now = now.Add(30 * time.Second)
			if _, _, err := s.get(key, auth.reader, false, "", nil); err != errHidden {
				t.Fatal("served expired data")
			}
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() { defer close(done); s.Run(ctx) }()
				synctest.Wait()
				<-time.After(c.ReapInterval)
				synctest.Wait()
				cancel()
				<-done
			})
			if s.stats.Boxes.Load() != 0 || s.stats.BoxBytes.Load() != 0 || len(s.index) != 0 {
				t.Fatal("reaper failed")
			}
			if c.BoxStore == "disk" {
				if files, err := records(c.BoxDir); err != nil || len(files) != 0 {
					t.Fatal("disk not purged", err)
				}
			}
		})
	}
}

func TestSimultaneousUpdates(t *testing.T) {
	for _, c := range []config.Config{config.Defaults(), diskConfig(t)} {
		t.Run(c.BoxStore, func(t *testing.T) {
			s := newStore(t, c, time.Now)
			key := s.keys.StorageKey("key")
			auth := createCondition()
			e, err := s.put(t.Context(), key, auth, nil)
			if err != nil {
				t.Fatal(err)
			}
			cond := condition{token: auth.token, match: e.etag()}
			start := make(chan struct{})
			results := make(chan error, 2)
			for i := range 2 {
				if err := s.preflight(key, cond); err != nil {
					t.Fatal(err)
				}
				go func() {
					<-start
					_, err := s.put(t.Context(), key, cond, []byte{byte(i)})
					results <- err
				}()
			}
			close(start)
			a, b := <-results, <-results
			if !(a == nil && b == errConflict || a == errConflict && b == nil) {
				t.Fatal(a, b)
			}
			if err := s.delete(t.Context(), key, auth.reader, ""); err != errHidden {
				t.Fatal("unauthorized delete")
			}
			if err := s.delete(t.Context(), key, auth.token, e.etag()); err != errConflict {
				t.Fatal("stale delete")
			}
			if err := s.delete(t.Context(), key, auth.token, ""); err != nil {
				t.Fatal(err)
			}
			if c.BoxStore == "disk" {
				if files, err := records(c.BoxDir); err != nil || len(files) != 0 {
					t.Fatal("undeleted file", err)
				}
			}
		})
	}
}
