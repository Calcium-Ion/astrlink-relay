// Package config loads the relay's environment and command-line settings.
package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	MaxControl = 4 << 10
	MaxFrame   = 64 << 10
	MaxBox     = 2 << 20
	Day        = 24 * time.Hour
)

type Config struct {
	Listen, Metrics, TLSCert, TLSKey string
	TrustProxy                       bool
	Trusted                          []netip.Prefix
	BoxStore, BoxDir                 string
	MasterKey                        []byte
	BoxTTL, ReapInterval             time.Duration
	Limits
}

type Limits struct {
	ControlBytes, FrameBytes, BufferBytes, BoxBytes                        int
	Handshake, WriteTimeout, PingInterval, IdleTimeout, DialTimeout        time.Duration
	PingRate, MissedPongs, RoomSeconds                                     int
	SessionBytes, IPBytes, StorageBytes                                    int64
	Connections, IPConnections, BoxConcurrency, IPBoxConcurrency, MaxBoxes int
	ConnectRate, ReserveRate, PutRate, MailboxRate, ReadRate, DeleteRate   int
}

func Defaults() Config {
	return Config{
		Listen: "127.0.0.1:8080", Metrics: "127.0.0.1:9090",
		BoxStore: "memory", BoxDir: "boxes", BoxTTL: 30 * Day, ReapInterval: time.Minute,
		Limits: Limits{
			ControlBytes: MaxControl, FrameBytes: MaxFrame, BufferBytes: 256 << 10, BoxBytes: MaxBox,
			Handshake: 5 * time.Second, WriteTimeout: 10 * time.Second, PingInterval: 30 * time.Second,
			PingRate: 60, MissedPongs: 3, IdleTimeout: 5 * time.Minute, DialTimeout: 30 * time.Second, RoomSeconds: 300,
			SessionBytes: 16 << 20, IPBytes: 128 << 20, StorageBytes: 1 << 30,
			Connections: 1024, IPConnections: 64, BoxConcurrency: 32, IPBoxConcurrency: 6, MaxBoxes: 10000,
			ConnectRate: 120, ReserveRate: 10, PutRate: 60, MailboxRate: 20, ReadRate: 120, DeleteRate: 20,
		},
	}
}

// Load uses RELAY_* settings for flags omitted from the command line.
// Only the environment can supply a master key or its file path.
func Load(args []string, help io.Writer) (Config, error) {
	return load(args, os.LookupEnv, help)
}

func load(args []string, env func(string) (string, bool), help io.Writer) (Config, error) {
	c := Defaults()
	f := flag.NewFlagSet("astrlink-relay", flag.ContinueOnError)
	// Suppress parser diagnostics: invalid arguments may contain secrets.
	f.SetOutput(io.Discard)
	f.Usage = func() {}
	f.StringVar(&c.Listen, "listen", c.Listen, "HTTP(S) listen address")
	f.StringVar(&c.Metrics, "metrics", c.Metrics, "loopback metrics address")
	f.StringVar(&c.TLSCert, "tls-cert", "", "TLS certificate chain file")
	f.StringVar(&c.TLSKey, "tls-key", "", "TLS private key file")
	f.BoolVar(&c.TrustProxy, "trust-proxy", false, "trust X-Forwarded-For from trusted CIDRs")
	cidrs := f.String("trusted-cidrs", "", "comma-separated proxy networks")
	f.StringVar(&c.BoxStore, "box-store", c.BoxStore, "memory or disk")
	f.StringVar(&c.BoxDir, "box-dir", c.BoxDir, "private disk store directory")
	ttl := f.String("box-ttl", "30d", "time since last PUT (duration or whole days)")
	f.DurationVar(&c.ReapInterval, "reap-interval", c.ReapInterval, "box expiry sweep interval")
	f.IntVar(&c.ControlBytes, "control-bytes", c.ControlBytes, "maximum control message bytes")
	f.IntVar(&c.FrameBytes, "frame-bytes", c.FrameBytes, "maximum binary message bytes")
	f.IntVar(&c.BufferBytes, "buffer-bytes", c.BufferBytes, "buffer bytes per direction")
	f.IntVar(&c.BoxBytes, "box-bytes", c.BoxBytes, "maximum object bytes")
	f.DurationVar(&c.Handshake, "handshake", c.Handshake, "first control message deadline")
	f.DurationVar(&c.WriteTimeout, "write-timeout", c.WriteTimeout, "tunnel write deadline")
	f.DurationVar(&c.PingInterval, "ping-interval", c.PingInterval, "tunnel ping interval")
	f.IntVar(&c.PingRate, "ping-rate", c.PingRate, "client pings per tunnel per minute")
	f.IntVar(&c.MissedPongs, "missed-pongs", c.MissedPongs, "consecutive unanswered pings")
	f.DurationVar(&c.IdleTimeout, "idle-timeout", c.IdleTimeout, "idle bridge timeout")
	f.DurationVar(&c.DialTimeout, "dial-timeout", c.DialTimeout, "pending dial timeout")
	f.IntVar(&c.RoomSeconds, "room-seconds", c.RoomSeconds, "maximum reservation seconds")
	f.Int64Var(&c.SessionBytes, "session-bytes", c.SessionBytes, "combined byte budget per bridge")
	f.Int64Var(&c.IPBytes, "ip-bytes", c.IPBytes, "tunnel and mailbox bytes per IP per minute")
	f.Int64Var(&c.StorageBytes, "storage-bytes", c.StorageBytes, "total object bytes")
	f.IntVar(&c.MaxBoxes, "max-boxes", c.MaxBoxes, "maximum object count")
	f.IntVar(&c.Connections, "connections", c.Connections, "global concurrent connection limit")
	f.IntVar(&c.IPConnections, "ip-connections", c.IPConnections, "per-IP concurrent requests and tunnels")
	f.IntVar(&c.BoxConcurrency, "box-concurrency", c.BoxConcurrency, "maximum concurrent mailbox requests")
	f.IntVar(&c.IPBoxConcurrency, "ip-box-concurrency", c.IPBoxConcurrency, "maximum concurrent mailbox requests per IP")
	f.IntVar(&c.ReadRate, "read-rate", c.ReadRate, "GETs and HEADs per IP per minute")
	f.IntVar(&c.DeleteRate, "delete-rate", c.DeleteRate, "DELETEs per IP per minute")
	f.IntVar(&c.ConnectRate, "connect-rate", c.ConnectRate, "tunnel upgrades per IP per minute")
	f.IntVar(&c.ReserveRate, "reserve-rate", c.ReserveRate, "reservations per IP per minute")
	f.IntVar(&c.PutRate, "put-rate", c.PutRate, "PUTs per IP per minute")
	f.IntVar(&c.MailboxRate, "mailbox-rate", c.MailboxRate, "PUTs per mailbox per minute")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		f.SetOutput(help)
		f.PrintDefaults()
		return Config{}, err
	} else if err != nil || f.NArg() != 0 {
		return Config{}, errors.New("invalid command-line options (try --help)")
	}
	explicit := make(map[string]bool, f.NFlag())
	f.Visit(func(fl *flag.Flag) { explicit[fl.Name] = true })
	var invalid error
	f.VisitAll(func(fl *flag.Flag) {
		if invalid != nil || explicit[fl.Name] {
			return
		}
		name := "RELAY_" + strings.ToUpper(strings.ReplaceAll(fl.Name, "-", "_"))
		if s, ok := env(name); ok && fl.Value.Set(s) != nil {
			invalid = fmt.Errorf("invalid %s", name)
		}
	})
	if invalid != nil {
		return Config{}, invalid
	}
	if *cidrs != "" {
		for _, s := range strings.Split(*cidrs, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				return Config{}, errors.New("invalid trusted CIDR")
			}
			c.Trusted = append(c.Trusted, p)
		}
	}
	if strings.HasSuffix(*ttl, "d") {
		days, err := strconv.ParseUint(strings.TrimSuffix(*ttl, "d"), 10, 8)
		if err != nil {
			return Config{}, errors.New("invalid box TTL")
		}
		c.BoxTTL = time.Duration(days) * Day
	} else {
		var err error
		c.BoxTTL, err = time.ParseDuration(*ttl)
		if err != nil {
			return Config{}, errors.New("invalid box TTL")
		}
	}
	if c.BoxStore == "disk" {
		value, _ := env("RELAY_STORAGE_MASTER_KEY")
		path, _ := env("RELAY_STORAGE_MASTER_KEY_FILE")
		if path != "" && value != "" {
			return Config{}, errors.New("configure only one storage master key source")
		}
		if path != "" {
			c.MasterKey = readSecret(path)
			if c.MasterKey == nil {
				return Config{}, errors.New("invalid RELAY_STORAGE_MASTER_KEY_FILE or permissions")
			}
		} else {
			c.MasterKey = decodeKey([]byte(value))
		}
	}
	if err := c.Validate(); err != nil {
		clear(c.MasterKey)
		return Config{}, err
	}
	return c, nil
}

// readSecret bounds the input even if a file is replaced while opening it.
// Diagnostics at the call site include neither the file path nor its contents.
func readSecret(path string) []byte {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || (runtime.GOOS != "windows" && current.Mode().Perm() != 0400) {
		return nil
	}
	// At most 64 hex characters plus one optional LF or CRLF.
	buf, err := io.ReadAll(io.LimitReader(f, 67))
	defer clear(buf)
	if err != nil || len(buf) > 66 {
		return nil
	}
	if bytes.HasSuffix(buf, []byte("\n")) {
		buf = bytes.TrimSuffix(buf, []byte("\n"))
		buf = bytes.TrimSuffix(buf, []byte("\r"))
	}
	return decodeKey(buf)
}

// decodeKey consumes the input buffer and returns a separate decoded key.
func decodeKey(src []byte) []byte {
	defer clear(src)
	key := make([]byte, 32)
	if len(src) == 64 {
		if _, err := hex.Decode(key, src); err == nil {
			return key
		}
	} else if (len(src) == 43 || len(src) == 44 && src[43] == '=') && bytes.IndexAny(src, "\r\n") == -1 {
		for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if n, err := e.Strict().Decode(key, src); err == nil && n == 32 {
				return key
			}
		}
	}
	clear(key)
	return nil
}

func checkAddress(s string) (bool, error) {
	host, port, err := net.SplitHostPort(s)
	p, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || p == 0 {
		return false, errors.New("invalid listen address or port")
	}
	if host == "" {
		return false, nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false, errors.New("listen host must be a literal IP")
	}
	return addr.IsLoopback(), nil
}

func (c Config) Validate() error {
	local, err := checkAddress(c.Listen)
	if err != nil {
		return err
	}
	if ok, err := checkAddress(c.Metrics); err != nil || !ok || c.Metrics == c.Listen {
		return errors.New("metrics requires a separate loopback address")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("both TLS certificate and key are required")
	}
	if c.TrustProxy != (len(c.Trusted) > 0) {
		return errors.New("trust-proxy and trusted-cidrs must be specified together")
	}
	for _, p := range c.Trusted {
		if !p.IsValid() || p.Addr().Is4In6() || p != p.Masked() || p.Bits() == 0 {
			return errors.New("invalid trusted CIDR")
		}
	}
	if !local && c.TLSCert == "" && !c.TrustProxy {
		return errors.New("non-loopback listener requires TLS or a trusted proxy")
	}
	if c.BoxStore != "memory" && c.BoxStore != "disk" {
		return errors.New("invalid box store")
	}
	if c.BoxStore == "disk" && (strings.TrimSpace(c.BoxDir) == "" || len(c.MasterKey) != 32) {
		return errors.New("disk storage requires a private directory and a 32-byte RELAY_STORAGE_MASTER_KEY")
	}
	if c.BoxTTL <= 0 || c.BoxTTL > 90*Day || c.ReapInterval <= 0 || c.ReapInterval > Day {
		return errors.New("invalid box TTL or reaper interval")
	}
	if c.ControlBytes <= 0 || c.ControlBytes > MaxControl || c.FrameBytes <= 0 || c.FrameBytes > MaxFrame ||
		c.BufferBytes < c.FrameBytes || c.BufferBytes > 256<<10 || c.BoxBytes <= 0 || c.BoxBytes > MaxBox {
		return errors.New("invalid frame, buffer or box size")
	}
	if c.Handshake <= 0 || c.Handshake > 5*time.Second || c.WriteTimeout <= 0 || c.WriteTimeout > 10*time.Second ||
		c.PingRate <= 0 || c.PingInterval <= 0 || c.PingInterval > time.Minute ||
		c.IdleTimeout <= 0 || c.IdleTimeout > 30*time.Minute || c.DialTimeout <= 0 || c.DialTimeout > 5*time.Minute || c.MissedPongs <= 0 || c.MissedPongs > 100 ||
		c.RoomSeconds <= 0 || c.RoomSeconds > 300 {
		return errors.New("invalid tunnel timeout or heartbeat")
	}
	if c.SessionBytes <= 0 || c.IPBytes <= 0 || c.StorageBytes <= 0 || c.MaxBoxes <= 0 || c.Connections <= 0 ||
		c.IPConnections <= 0 || c.IPBoxConcurrency <= 0 || c.IPBoxConcurrency >= c.BoxConcurrency ||
		c.ReadRate <= 0 || c.DeleteRate <= 0 || c.ConnectRate <= 0 || c.ReserveRate <= 0 || c.PutRate <= 0 || c.MailboxRate <= 0 {
		return errors.New("invalid quota")
	}
	return nil
}
