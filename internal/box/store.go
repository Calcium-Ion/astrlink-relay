// Package box implements one expiring opaque snapshot per mailbox.
package box

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"hash/maphash"
	"sync"
	"time"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/crypto"
	"github.com/Calcium-Ion/astrlink-relay/internal/limits"
	"github.com/Calcium-Ion/astrlink-relay/internal/metrics"
)

var (
	errBandwidth   = errors.New("bandwidth quota")
	errMailboxRate = errors.New("mailbox PUT quota")
	errHidden      = errors.New("unavailable")
	errConflict    = errors.New("version conflict")
	errFull        = errors.New("storage quota")
)

type metadata struct {
	Read, Write crypto.Hash
	Version     [16]byte
	Expires     int64
}

func (m metadata) etag() string { return `"` + hex.EncodeToString(m.Version[:]) + `"` }

type entry struct {
	metadata
	size int64
}

// An operation can be visible even if the subsequent directory sync failed.
// In that case the index must still follow the committed name.
type backend interface {
	read(key string, expected metadata) ([]byte, error)
	write(ctx context.Context, key string, m metadata, data []byte) (committed bool, err error)
	remove(ctx context.Context, key string) (committed bool, err error)
}

type Store struct {
	// Acquire a stripe before mu. No disk I/O, encryption or waiting on
	// another stripe is allowed under mu.
	seed           maphash.Seed
	stripes        [256]sync.RWMutex
	reservedBytes  int64
	reservedBoxes  int
	release        func() error
	mu             sync.RWMutex
	files          backend
	keys           *crypto.Keys
	index          map[string]entry
	used, capacity int64
	maxBoxes       int
	ttl, interval  time.Duration
	now            func() time.Time
	stats          *metrics.Metrics
}

func New(c config.Config, stats *metrics.Metrics, now func() time.Time) (*Store, error) {
	master := c.MasterKey
	if c.BoxStore == "memory" {
		master = make([]byte, 32)
		rand.Read(master)
		defer clear(master)
	}
	keys, err := crypto.Derive(master)
	if err != nil {
		return nil, err
	}
	s := &Store{seed: maphash.MakeSeed(), keys: keys, index: make(map[string]entry), capacity: c.StorageBytes, maxBoxes: c.MaxBoxes,
		ttl: c.BoxTTL, interval: c.ReapInterval, now: now, stats: stats}
	switch c.BoxStore {
	case "memory":
		s.files = &memory{items: make(map[string][]byte)}
	case "disk":
		d := &disk{dir: c.BoxDir, keys: keys}
		s.files = d
		if err := d.restore(s, c.BoxBytes); err != nil {
			s.Close()
			return nil, err
		}
	default:
		return nil, errors.New("invalid box store")
	}
	s.publish()
	return s, nil
}

// Close releases the directory lease after the last handler and sweep exit.
func (s *Store) Close() error {
	if s.release != nil {
		return s.release()
	}
	return nil
}

func (s *Store) stripe(key string) *sync.RWMutex {
	return &s.stripes[byte(maphash.String(s.seed, key))]
}

func (s *Store) publish() {
	s.stats.Boxes.Store(int64(len(s.index)))
	s.stats.BoxBytes.Store(s.used)
}

// Always compare both digests, even on a miss. Expiry is enforced on access,
// independently of the background physical deletion schedule.
func (s *Store) lookup(key string, token crypto.Hash, write bool) (entry, bool, bool) {
	e, present := s.index[key]
	writer := e.Write.Matches(token)
	reader := e.Read.Matches(token)
	live := present && s.now().UnixNano() < e.Expires
	return e, live, live && (writer || (!write && reader))
}

func (s *Store) get(key string, token crypto.Hash, head bool, match string, allow func(int64) bool) (entry, []byte, error) {
	lock := s.stripe(key)
	lock.RLock()
	defer lock.RUnlock()
	s.mu.RLock()
	e, _, ok := s.lookup(key, token, false)
	s.mu.RUnlock()
	if !ok {
		return entry{}, nil, errHidden
	}
	if head || match == e.etag() || match == "*" {
		return e, nil, nil
	}
	if allow != nil && !allow(e.size) {
		return entry{}, nil, errBandwidth
	}
	b, err := s.files.read(key, e.metadata)
	return e, b, err
}

type condition struct {
	token, reader crypto.Hash
	create        bool
	match         string
	quota         *limits.Limiter
}

// Both the preflight and the commit check the condition. The body is read
// outside the lock and a concurrent winner cannot be overwritten.
func (s *Store) check(key string, c condition) (entry, error) {
	old, exists, ok := s.lookup(key, c.token, true)
	if !exists && c.create {
		// A deleted or expired name may still have a counter. Check again
		// under the stripe at commit, without allocating for unseen names.
		if c.quota != nil && !c.quota.CanCreateMailbox(key) {
			return entry{}, errMailboxRate
		}
		return old, nil
	}
	if !ok {
		return entry{}, errHidden
	}
	if c.create || c.match != old.etag() {
		return entry{}, errConflict
	}
	return old, nil
}

func (s *Store) preflight(key string, c condition) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, err := s.check(key, c); err != nil {
		return err
	}
	// Charge an authenticated update once, before the body is read.
	if !c.create && c.quota != nil && !c.quota.PutMailbox(key) {
		return errMailboxRate
	}
	return nil
}

func (s *Store) put(ctx context.Context, key string, c condition, data []byte) (entry, error) {
	e, err := s.tryPut(ctx, key, c, data)
	if err != errFull {
		return e, err
	}
	// Sweep outside the target stripe and recheck the condition on retry.
	s.reap(ctx)
	return s.tryPut(ctx, key, c, data)
}

func (s *Store) tryPut(ctx context.Context, key string, c condition, data []byte) (entry, error) {
	lock := s.stripe(key)
	lock.Lock()
	defer lock.Unlock()
	if err := ctx.Err(); err != nil {
		return entry{}, err
	}
	size := int64(len(data))
	s.mu.Lock()
	old, err := s.check(key, c)
	if err != nil {
		s.mu.Unlock()
		return entry{}, err
	}
	// An expired name being recreated already occupies a slot. Reserve
	// growth only: another writer cannot spend an uncommitted shrink.
	_, exists := s.index[key]
	growth := max(int64(0), size-old.size)
	if (!exists && len(s.index)+s.reservedBoxes >= s.maxBoxes) || growth > s.capacity-s.used-s.reservedBytes {
		s.mu.Unlock()
		return entry{}, errFull
	}
	if !exists {
		s.reservedBoxes++
	}
	s.reservedBytes += growth
	s.mu.Unlock()

	m := old.metadata
	if c.create {
		m.Read, m.Write = c.reader, c.token
	}
	rand.Read(m.Version[:])
	m.Expires = s.now().Add(s.ttl).UnixNano()
	e := entry{m, size}
	committed, err := s.files.write(ctx, key, m, data)
	if committed && c.create && c.quota != nil {
		// The stripe still excludes competing creates. Record this one
		// before publishing the index entry to authenticated updates.
		c.quota.PutMailbox(key)
	}

	s.mu.Lock()
	if !exists {
		s.reservedBoxes--
	}
	s.reservedBytes -= growth
	if committed {
		s.index[key] = e
		s.used += size - old.size
		s.publish()
	}
	s.mu.Unlock()
	return e, err
}

func (s *Store) delete(ctx context.Context, key string, token crypto.Hash, match string) error {
	// Wrong credentials must not queue for an exclusive stripe.
	s.mu.RLock()
	_, _, ok := s.lookup(key, token, true)
	s.mu.RUnlock()
	if !ok {
		return errHidden
	}
	lock := s.stripe(key)
	lock.Lock()
	defer lock.Unlock()
	s.mu.RLock()
	e, _, ok := s.lookup(key, token, true)
	s.mu.RUnlock()
	if !ok {
		return errHidden
	}
	if match != "" && match != e.etag() {
		return errConflict
	}
	return s.remove(ctx, key, e)
}

// The caller holds the object's stripe for the full transaction.
func (s *Store) remove(ctx context.Context, key string, e entry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	committed, err := s.files.remove(ctx, key)
	if committed {
		s.mu.Lock()
		delete(s.index, key)
		s.used -= e.size
		s.publish()
		s.mu.Unlock()
	}
	return err
}

func (s *Store) reap(ctx context.Context) {
	now := s.now().UnixNano()
	var expired []string
	s.mu.RLock()
	for k, e := range s.index {
		if ctx.Err() != nil {
			break
		}
		if now >= e.Expires {
			expired = append(expired, k)
		}
	}
	s.mu.RUnlock()
	for _, k := range expired {
		if ctx.Err() != nil {
			return
		}
		lock := s.stripe(k)
		lock.Lock()
		s.mu.RLock()
		e, ok := s.index[k]
		s.mu.RUnlock()
		if ok && now >= e.Expires {
			if err := s.remove(ctx, k, e); err != nil && ctx.Err() == nil {
				s.stats.StorageErrors.Add(1)
			}
		}
		lock.Unlock()
	}
}

func (s *Store) Run(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.reap(ctx)
		}
	}
}
