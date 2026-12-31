package box

import (
	"context"
	"sync"
)

// The map lock protects concurrent accesses through distinct stripes.
// Payloads are immutable after publication and can outlive replacement.
type memory struct {
	mu    sync.RWMutex
	items map[string][]byte
}

func (m *memory) read(key string, _ metadata) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.items[key], nil
}

func (m *memory) write(ctx context.Context, key string, _ metadata, data []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	m.items[key] = data
	return true, nil
}

func (m *memory) remove(ctx context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	delete(m.items, key)
	return true, nil
}
