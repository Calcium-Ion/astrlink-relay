package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestRecord(t *testing.T) {
	if _, err := Derive(nil); err == nil {
		t.Fatal("missing key")
	}
	master := bytes.Repeat([]byte{1}, 32)
	keys, err := Derive(master)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := Derive(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	key := keys.StorageKey("id")
	h := hmac.New(sha256.New, keys.pepper)
	h.Write([]byte("box-key-v1id"))
	if key != hex.EncodeToString(h.Sum(nil)) || key == wrong.StorageKey("id") {
		t.Fatal("pepper")
	}
	msg := []byte("client ciphertext")
	a, b := keys.Seal(key, msg), keys.Seal(key, msg)
	if len(a) != 1+12+len(msg)+16 || bytes.Equal(a[1:13], b[1:13]) {
		t.Fatal("nonce")
	}
	if plain, err := keys.Open(key, a); err != nil || !bytes.Equal(plain, msg) {
		t.Fatal("round trip", err)
	}
	if _, err := wrong.Open(key, a); err == nil {
		t.Fatal("wrong key")
	}
	if _, err := keys.Open("other", a); err == nil {
		t.Fatal("substitution")
	}
	for i := range a {
		a[i] ^= 1
		if _, err := keys.Open(key, a); err == nil {
			t.Errorf("accepted corruption at %d", i)
		}
		a[i] ^= 1
	}
	if Digest(msg).Matches(Digest(nil)) || !Digest(msg).Matches(sha256.Sum256(msg)) {
		t.Fatal("digest")
	}
}
