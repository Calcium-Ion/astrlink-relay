// Package crypto provides the relay's local storage and credential primitives.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

type Hash [sha256.Size]byte

func Digest(token []byte) Hash { return sha256.Sum256(token) }

func (h Hash) Matches(other Hash) bool {
	return subtle.ConstantTimeCompare(h[:], other[:]) == 1
}

// Decode32 accepts only canonical unpadded base64url encodings of 32 bytes.
func Decode32(s string) ([32]byte, bool) {
	if len(s) != 43 {
		return [32]byte{}, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != 32 {
		return [32]byte{}, false
	}
	return [32]byte(b), true
}

type Keys struct {
	aead   cipher.AEAD
	pepper []byte
}

func Derive(master []byte) (*Keys, error) {
	if len(master) != 32 {
		return nil, errors.New("invalid storage key size")
	}
	rest, err := hkdf.Key(sha256.New, master, nil, "astrlink-relay/v1/K_rest", 32)
	if err != nil {
		return nil, err
	}
	defer clear(rest)
	pepper, err := hkdf.Key(sha256.New, master, nil, "astrlink-relay/v1/K_pepper", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(rest)
	if err != nil {
		return nil, err
	}
	// The standard library prepends a fresh 96-bit nonce to every sealed record.
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Keys{aead, pepper}, nil
}

func (k *Keys) StorageKey(mailbox string) string {
	m := hmac.New(sha256.New, k.pepper)
	m.Write([]byte("box-key-v1"))
	m.Write([]byte(mailbox))
	return hex.EncodeToString(m.Sum(nil))
}

const version byte = 1

func (k *Keys) Seal(key string, plaintext []byte) []byte {
	return k.aead.Seal([]byte{version}, nil, plaintext, append([]byte{version}, key...))
}

func (k *Keys) Open(key string, record []byte) ([]byte, error) {
	if len(record) < 1 || record[0] != version {
		return nil, errors.New("invalid storage format")
	}
	return k.aead.Open(nil, nil, record[1:], append([]byte{version}, key...))
}
