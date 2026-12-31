package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

type env map[string]string

func (e env) lookup(k string) (string, bool) { s, ok := e[k]; return s, ok }

func TestLoad(t *testing.T) {
	got, err := load(nil, env{}.lookup, io.Discard)
	if err != nil || !reflect.DeepEqual(got, Defaults()) {
		t.Fatal("defaults", err)
	}
	key := bytes.Repeat([]byte{255}, 32)
	for _, s := range []string{hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key)} {
		e := env{"RELAY_BOX_STORE": "disk", "RELAY_STORAGE_MASTER_KEY": s, "RELAY_BOX_TTL": "90d", "RELAY_PUT_RATE": "9"}
		c, err := load([]string{"--put-rate=4", "--listen=:8080", "--trust-proxy", "--trusted-cidrs=127.0.0.1/32,::1/128"}, e.lookup, io.Discard)
		if err != nil || !bytes.Equal(c.MasterKey, key) || c.BoxTTL != 90*Day || c.PutRate != 4 || len(c.Trusted) != 2 {
			t.Fatal("disk/proxy configuration", err)
		}
	}
	c, err := load([]string{"--listen=:443", "--tls-cert=cert", "--tls-key=key", "--metrics=[::1]:9988", "--box-ttl=10h"}, env{}.lookup, io.Discard)
	if err != nil || c.BoxTTL != 10*time.Hour {
		t.Fatal("TLS", err)
	}
}

func TestFlagsOverrideMalformedEnv(t *testing.T) {
	e := env{
		"RELAY_BOX_TTL":       "bad",
		"RELAY_PUT_RATE":      "bad",
		"RELAY_TRUST_PROXY":   "bad",
		"RELAY_REAP_INTERVAL": "5m",
	}
	c, err := load([]string{"--box-ttl", "7d", "--put-rate=4", "--trust-proxy=false"}, e.lookup, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.BoxTTL != 7*Day || c.PutRate != 4 || c.TrustProxy || c.ReapInterval != 5*time.Minute {
		t.Fatalf("got TTL %v, PUT rate %d, trust proxy %t, reap interval %v", c.BoxTTL, c.PutRate, c.TrustProxy, c.ReapInterval)
	}
	for _, name := range []string{"RELAY_BOX_TTL", "RELAY_PUT_RATE", "RELAY_TRUST_PROXY"} {
		if _, err := load([]string{"--read-rate=2"}, env{name: "bad"}.lookup, io.Discard); err == nil {
			t.Errorf("accepted malformed %s without a matching flag", name)
		}
	}
}

func TestReject(t *testing.T) {
	for _, args := range []string{
		"--listen=bad", "--listen=:8080", "--metrics=0.0.0.0:9100", "--metrics=localhost:9000", "--metrics=127.0.0.1:8080",
		"--tls-key=x", "--tls-cert=x", "--trust-proxy", "--trusted-cidrs=198.51.100.0/24", "--trust-proxy --trusted-cidrs=0.0.0.0/0",
		"--trust-proxy --trusted-cidrs=invalid", "--box-store=disk", "--box-store=sql", "--box-ttl=91d", "--box-ttl=0", "--box-ttl=-1d",
		"--control-bytes=4097", "--frame-bytes=65537", "--buffer-bytes=512", "--box-bytes=2097153", "--handshake=6s", "--room-seconds=301",
		"--missed-pongs=0", "--storage-bytes=-1", "--box-concurrency=0", "--ip-connections=0", "--put-rate=0", "--session-bytes=0", "--max-boxes=0",
		"--dial-timeout=0", "--dial-timeout=301s", "--ping-interval=61s", "--idle-timeout=31m", "--box-ttl=bad", "--box-ttl=1xd",
		"--box-ttl=9999999999999999999999d", "--ping-rate=0", "--read-rate=0", "--delete-rate=0", "--ip-box-concurrency=0", "--ip-box-concurrency=32", "--box-concurrency=5", "--storage-master-key=secret", "--unknown", "unexpected",
	} {
		if _, err := load(strings.Fields(args), env{}.lookup, io.Discard); err == nil {
			t.Errorf("accepted %s", args)
		}
	}
}

func TestNoSecretDiagnostics(t *testing.T) {
	var out bytes.Buffer
	e := env{"RELAY_BOX_STORE": "disk", "RELAY_STORAGE_MASTER_KEY": "secret"}
	for _, args := range [][]string{nil, {"--put-rate=secret"}, {"--help"}} {
		_, err := load(args, e.lookup, &out)
		if err == nil || strings.Contains(err.Error()+out.String(), "secret") {
			t.Fatal("unsafe diagnostics")
		}
		if len(args) > 0 && args[0] == "--help" && (err != flag.ErrHelp || out.Len() == 0) {
			t.Fatal("help")
		}
	}
}

func TestMasterKeyFile(t *testing.T) {
	key := bytes.Repeat([]byte{0xfb}, 32)
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	e := env{"RELAY_BOX_STORE": "disk", "RELAY_STORAGE_MASTER_KEY_FILE": path}
	reject := func() {
		t.Helper()
		c, err := load(nil, e.lookup, io.Discard)
		if err == nil || c.MasterKey != nil || strings.Contains(err.Error(), path) || strings.Contains(err.Error(), hex.EncodeToString(key)) {
			t.Fatal("invalid source accepted or exposed")
		}
	}
	reject()
	for _, contents := range []string{hex.EncodeToString(key) + "\n", base64.RawURLEncoding.EncodeToString(key) + "\r\n", base64.StdEncoding.EncodeToString(key)} {
		if err := os.WriteFile(path, []byte(contents), 0400); err != nil {
			t.Fatal(err)
		}
		cfg, err := load(nil, e.lookup, io.Discard)
		if err != nil || !bytes.Equal(cfg.MasterKey, key) {
			t.Fatal("file key", err)
		}
		e["RELAY_STORAGE_MASTER_KEY"] = hex.EncodeToString(key)
		reject()
		delete(e, "RELAY_STORAGE_MASTER_KEY")
		if runtime.GOOS != "windows" {
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			reject()
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cfg.MasterKey, key) {
			t.Fatal("decoded key depends on file lifetime")
		}
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n\n\n"), 0400); err != nil {
		t.Fatal(err)
	}
	reject()
	e["RELAY_STORAGE_MASTER_KEY_FILE"] = dir
	reject()
	for _, s := range []string{hex.EncodeToString(key), "malformed"} {
		src := []byte(s)
		decodeKey(src)
		if !bytes.Equal(src, make([]byte, len(src))) {
			t.Fatal("encoded buffer retained")
		}
	}
}
