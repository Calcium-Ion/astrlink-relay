package box

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/crypto"
)

type disk struct {
	dir  string
	keys *crypto.Keys
}

var (
	objectName = regexp.MustCompile(`^[0-9a-f]{64}\.box$`)
	tempName   = regexp.MustCompile(`^\.relay-[0-9]+$`)
	errRecord  = errors.New("invalid encrypted record")
)

func (d *disk) path(key string) string { return filepath.Join(d.dir, key+".box") }

// restore authenticates the entire index before serving any requests. Only
// one relay process may own this directory.
func (d *disk) restore(s *Store, maxBytes int) error {
	if err := os.MkdirAll(d.dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(d.dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("invalid storage directory")
	}
	dir, err := os.Open(d.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := privateDir(dir); err != nil {
		return err
	}
	lock, err := lockDirectory(filepath.Join(d.dir, ".lock"))
	if err != nil {
		return err
	}
	s.release = sync.OnceValue(lock.Close)
	// Finish scanning and authenticating before modifying the directory.
	var obsolete []string
	for {
		files, err := dir.ReadDir(128)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		for _, f := range files {
			if tempName.MatchString(f.Name()) && f.Type().IsRegular() {
				obsolete = append(obsolete, f.Name())
				continue
			}
			if !objectName.MatchString(f.Name()) {
				continue
			}
			if !f.Type().IsRegular() {
				return errRecord
			}
			key := strings.TrimSuffix(f.Name(), ".box")
			m, data, err := d.load(key)
			if err != nil {
				return err
			}
			if m.Expires <= s.now().UnixNano() {
				obsolete = append(obsolete, f.Name())
				continue
			}
			size := int64(len(data))
			if len(data) > maxBytes || size > s.capacity-s.used || len(s.index) >= s.maxBoxes {
				return errFull
			}
			s.index[key] = entry{m, size}
			s.used += size
		}
	}
	for _, name := range obsolete {
		if err := os.Remove(filepath.Join(d.dir, name)); err != nil {
			return err
		}
	}
	return syncDirectory(dir)
}

func (d *disk) load(key string) (metadata, []byte, error) {
	var m metadata
	f, err := os.Open(d.path(key))
	if err != nil {
		return m, nil, err
	}
	defer f.Close()
	// Bound reads even when the storage directory contains a damaged record.
	raw, err := io.ReadAll(io.LimitReader(f, config.MaxBox+1024))
	if err != nil {
		return m, nil, err
	}
	plain, err := d.keys.Open(key, raw)
	if err != nil {
		return m, nil, errRecord
	}
	n, err := binary.Decode(plain, binary.BigEndian, &m)
	if err != nil || len(plain)-n > config.MaxBox {
		return m, nil, errRecord
	}
	return m, plain[n:], nil
}

func (d *disk) read(key string, expected metadata) ([]byte, error) {
	m, b, err := d.load(key)
	if err != nil {
		return nil, err
	}
	if m != expected {
		return nil, errRecord
	}
	return b, nil
}

func (d *disk) write(ctx context.Context, key string, m metadata, data []byte) (bool, error) {
	buf := make([]byte, binary.Size(m)+len(data))
	n, err := binary.Encode(buf, binary.BigEndian, m)
	if err != nil {
		return false, err
	}
	copy(buf[n:], data)
	sealed := d.keys.Seal(key, buf)
	f, err := os.CreateTemp(d.dir, ".relay-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(sealed); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return false, err
	}
	if err = ctx.Err(); err != nil {
		return false, err
	}
	if err = os.Rename(f.Name(), d.path(key)); err != nil {
		return false, err
	}
	return true, d.sync()
}

func (d *disk) remove(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := os.Remove(d.path(key)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, d.sync()
}

func (d *disk) sync() error {
	dir, err := os.Open(d.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return syncDirectory(dir)
}
