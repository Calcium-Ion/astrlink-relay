// Package tunnel matches WebSocket peers and blindly forwards binary messages.
package tunnel

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"unicode/utf8"

	"github.com/Calcium-Ion/astrlink-relay/internal/crypto"
)

const (
	Protocol    = "astrlink-relay.v1"
	Path        = "/v1/tunnel"
	unavailable = `{"v":1,"ok":false,"code":"UNAVAILABLE"}`
	taken       = `{"v":1,"ok":false,"code":"ROOM_TAKEN"}`
	invalid     = `{"v":1,"ok":false,"code":"INVALID"}`
	limited     = `{"v":1,"ok":false,"code":"RATE_LIMITED"}`
	registered  = `{"v":1,"ok":true,"state":"registered"}`
	bridged     = `{"v":1,"ok":true,"state":"bridged"}`
)

var validRoom = regexp.MustCompile(`^([0-9]{6,12}|[A-Z2-7]{6,12})$`)

type control struct {
	op, room, route, session string
	ttl                      int
	token, dialHash          crypto.Hash
}

// The v1 schema is a single flat object. Decode tokens individually so field
// names are exact and duplicates (including escaped spellings) cannot alias.
func parse(data []byte, maxTTL int) (control, bool) {
	var c control
	if !utf8.Valid(data) {
		return c, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return c, false
	}
	seen := make(map[string]bool)
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		if err != nil || !ok || seen[key] {
			return c, false
		}
		seen[key] = true
		v, err := d.Token()
		if err != nil {
			return c, false
		}
		s, isString := v.(string)
		switch key {
		case "v":
			if v != json.Number("1") {
				return c, false
			}
		case "op":
			if !isString {
				return c, false
			}
			c.op = s
		case "room":
			if !validRoom.MatchString(s) {
				return c, false
			}
			c.room = s
		case "ttl_sec":
			n, ok := v.(json.Number)
			if !ok {
				return c, false
			}
			c.ttl, err = strconv.Atoi(n.String())
			if err != nil || c.ttl < 1 || c.ttl > maxTTL {
				return c, false
			}
		case "route_id", "session_id", "register_token", "dial_token", "dial_token_hash":
			raw, ok := crypto.Decode32(s)
			if !ok {
				return c, false
			}
			switch key {
			case "route_id":
				c.route = s
			case "session_id":
				c.session = s
			case "dial_token_hash":
				c.dialHash = raw
			default:
				c.token = crypto.Digest(raw[:])
			}
		default:
			return c, false
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return c, false
	}
	if _, err := d.Token(); err != io.EOF || !seen["v"] {
		return c, false
	}
	switch c.op {
	case "reserve":
		if !seen["ttl_sec"] {
			c.ttl = maxTTL
			seen["ttl_sec"] = true
		}
		return c, len(seen) == 4 && seen["room"]
	case "join":
		return c, len(seen) == 3 && seen["room"]
	case "register":
		return c, len(seen) == 5 && seen["route_id"] && seen["register_token"] && seen["dial_token_hash"] && !c.token.Matches(c.dialHash)
	case "dial":
		return c, len(seen) == 4 && seen["route_id"] && seen["dial_token"]
	case "accept":
		return c, len(seen) == 5 && seen["route_id"] && seen["register_token"] && seen["session_id"]
	}
	return c, false
}
