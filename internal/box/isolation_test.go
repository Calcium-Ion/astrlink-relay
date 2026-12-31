package box

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/metrics"
)

type gatedBackend struct {
	backend
	key     string
	reading bool
	entered chan struct{}
	resume  chan struct{}
}

func (b *gatedBackend) write(ctx context.Context, key string, m metadata, body []byte) (bool, error) {
	if !b.reading && key == b.key {
		close(b.entered)
		<-b.resume
	}
	return b.backend.write(ctx, key, m, body)
}

func (b *gatedBackend) read(key string, m metadata) ([]byte, error) {
	if b.reading && key == b.key {
		close(b.entered)
		<-b.resume
	}
	return b.backend.read(key, m)
}

func otherKey(s *Store, key string) string {
	for n := 0; ; n++ {
		k := s.keys.StorageKey(fmt.Sprint(n))
		if s.stripe(k) != s.stripe(key) {
			return k
		}
	}
}

func TestDiskIsolationAndReservations(t *testing.T) {
	for _, reading := range []bool{false, true} {
		t.Run(fmt.Sprintf("read=%t", reading), func(t *testing.T) {
			c := diskConfig(t)
			c.StorageBytes = 6
			s := newStore(t, c, time.Now)
			auth := createCondition()
			key := s.keys.StorageKey("blocked")
			other := otherKey(s, key)
			if reading {
				if _, err := s.put(t.Context(), key, auth, []byte("full")); err != nil {
					t.Fatal(err)
				}
			}
			gate := &gatedBackend{s.files, key, reading, make(chan struct{}), make(chan struct{})}
			s.files = gate
			done := make(chan error, 1)
			go func() {
				if reading {
					_, _, err := s.get(key, auth.reader, false, "", nil)
					done <- err
				} else {
					_, err := s.put(t.Context(), key, auth, []byte("full"))
					done <- err
				}
			}()
			<-gate.entered
			defer func() {
				close(gate.resume)
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			if !s.mu.TryLock() {
				t.Fatal("global index locked during disk operation")
			}
			s.mu.Unlock()
			if _, err := s.put(t.Context(), other, auth, []byte("big")); err != errFull {
				t.Fatal("reserved growth lost", err)
			}
			if _, err := s.put(t.Context(), other, auth, []byte("ok")); err != nil {
				t.Fatal("unrelated write", err)
			}
			if _, body, err := s.get(other, auth.reader, false, "", nil); err != nil || string(body) != "ok" {
				t.Fatal("unrelated read", err)
			}
			if err := s.delete(t.Context(), key, auth.reader, ""); err != errHidden {
				t.Fatal("unauthorized DELETE", err)
			}
		})
	}
}

type cancelWrite struct {
	backend
	cancel context.CancelFunc
}

func (b cancelWrite) write(ctx context.Context, key string, m metadata, data []byte) (bool, error) {
	b.cancel()
	return b.backend.write(ctx, key, m, data)
}

func TestCanceledCommitRollsBackReservation(t *testing.T) {
	for _, c := range []config.Config{config.Defaults(), diskConfig(t)} {
		t.Run(c.BoxStore, func(t *testing.T) {
			c.StorageBytes, c.MaxBoxes = 4, 1
			s := newStore(t, c, time.Now)
			auth := createCondition()
			key := s.keys.StorageKey("key")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			files := s.files
			s.files = cancelWrite{files, cancel}
			if _, err := s.put(ctx, key, auth, []byte("lost")); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if s.reservedBytes != 0 || s.reservedBoxes != 0 || s.used != 0 || len(s.index) != 0 {
				t.Fatal("leaked reservation")
			}
			s.files = files
			if _, err := s.put(t.Context(), key, auth, []byte("live")); err != nil {
				t.Fatal(err)
			}
			if err := s.delete(ctx, key, auth.token, ""); !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled delete", err)
			}
			if _, b, err := s.get(key, auth.reader, false, "", nil); err != nil || string(b) != "live" {
				t.Fatal("lost committed snapshot", err)
			}
		})
	}
}

type cancelAfterOne struct {
	backend
	cancel context.CancelFunc
	n      int
}

func (b *cancelAfterOne) remove(ctx context.Context, key string) (bool, error) {
	b.n++
	ok, err := b.backend.remove(ctx, key)
	b.cancel()
	return ok, err
}

func TestCanceledSweepAndOnDemandReclamation(t *testing.T) {
	for _, c := range []config.Config{config.Defaults(), diskConfig(t)} {
		t.Run(c.BoxStore, func(t *testing.T) {
			now := time.Unix(1, 0)
			c.StorageBytes, c.MaxBoxes, c.BoxTTL = 9, 3, time.Minute
			s := newStore(t, c, func() time.Time { return now })
			auth := createCondition()
			for _, id := range []string{"a", "b", "c"} {
				if _, err := s.put(t.Context(), s.keys.StorageKey(id), auth, []byte("old")); err != nil {
					t.Fatal(err)
				}
			}
			now = now.Add(c.BoxTTL)
			key := s.keys.StorageKey("a")
			if _, err := s.put(t.Context(), key, auth, []byte("x")); err != nil || s.used != 7 || len(s.index) != 3 {
				t.Fatal("expired recreation accounting", s.used, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stop := &cancelAfterOne{backend: s.files, cancel: cancel}
			s.files = stop
			s.reap(ctx)
			if stop.n != 1 || s.used != 4 || len(s.index) != 2 || s.stats.StorageErrors.Load() != 0 {
				t.Fatal("sweep did not stop")
			}
			s.files = stop.backend
			if _, err := s.put(t.Context(), s.keys.StorageKey("d"), auth, []byte("12345678")); err != nil {
				t.Fatal("on-demand cleanup", err)
			}
			if s.used != 9 || len(s.index) != 2 || s.stats.BoxBytes.Load() != 9 || s.stats.Boxes.Load() != 2 {
				t.Fatal("inaccurate quota")
			}
			if _, data, err := s.get(key, auth.token, false, "", nil); err != nil || string(data) != "x" {
				t.Fatal("deleted live replacement", err)
			}
		})
	}
}

func TestDiskLeaseAndRestoreLimits(t *testing.T) {
	c := diskConfig(t)
	if err := os.Chmod(c.BoxDir, 0755); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1, 0)
	clock := func() time.Time { return now }
	s := newStore(t, c, clock)
	if info, err := os.Stat(c.BoxDir); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0700) {
		t.Fatal("directory permissions", err)
	}
	if _, err := New(c, &metrics.Metrics{}, clock); err == nil {
		t.Fatal("second store acquired directory")
	}
	key := s.keys.StorageKey("one")
	if _, err := s.put(t.Context(), key, createCondition(), []byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for i := range 150 {
		if err := os.WriteFile(filepath.Join(c.BoxDir, fmt.Sprintf(".relay-%d", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	c.BoxBytes = 3
	if _, err := New(c, &metrics.Metrics{}, clock); !errors.Is(err, errFull) {
		t.Fatal("oversized restored snapshot", err)
	}
	if files, err := records(c.BoxDir); err != nil || len(files) != 151 {
		t.Fatal("failed restore deleted entries", err)
	}
	now = now.Add(c.BoxTTL)
	s = newStore(t, c, clock)
	if files, err := records(c.BoxDir); err != nil || len(files) != 0 || s.used != 0 {
		t.Fatal("incomplete startup sweep", err)
	}
}
