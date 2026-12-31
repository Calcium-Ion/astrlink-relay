package tunnel

import (
	"strings"
	"testing"
)

func TestStrictControl(t *testing.T) {
	for _, data := range []string{
		`{"v":1,"op":"join","room":"ABC234"}`,
		`{"op":"reserve","room":"123456789012","ttl_sec":300,"v":1}`,
		`{"v":1,"op":"reserve","room":"123456"}`,
	} {
		if _, ok := parse([]byte(data), 300); !ok {
			t.Errorf("rejected %s", data)
		}
	}
	for _, data := range []string{
		"", "null", "[]", `{"v":1,"op":"join","room":"123456"}{}`,
		`{"v":1,"op":"join","room":"123456","room":"234567"}`,
		`{"v":1,"op":"join","room":"123456","\u0072oom":"234567"}`,
		`{"v":1,"op":"join","room":"123456","extra":null}`,
		`{"v":1,"op":"join","room":"123456","ttl_sec":5}`,
		`{"v":1,"op":"join","room":"123456","Room":"123456"}`,
		`{"v":1,"op":"join","ROOM":"123456"}`, `{"v":1,"op":"join","room":["123456"]}`,
		`{"v":1,"op":"join","room":"12345"}`, `{"v":1,"op":"join","room":"1234567890123"}`,
		`{"v":1,"op":"join","room":"ABC-12"}`, `{"v":1,"op":"join","room":123456}`,
		`{"v":1,"op":"reserve","room":"123456","ttl_sec":301}`,
		`{"v":1,"op":"reserve","room":"123456","ttl_sec":0}`,
		`{"v":1,"op":"reserve","room":"123456","ttl_sec":1.0}`,
		`{"v":1,"op":"join","room":"123456","v":1}`, `{"v":1,"op":"join","op":"reserve","room":"123456"}`,
		`{"v":1,"op":"register","route_id":"short"}`, `{"v":1,"op":"dial","route_id":"` + strings.Repeat("A", 43) + `","dial_token":"` + strings.Repeat("B", 43) + `"}`,
		`{"v":2,"op":"join","room":"123456"}`, `{"v":"1","op":"join","room":"123456"}`,
		`{"v":1,"op":"join","room":"123456"}null`, `{"v":1,"op":"join","room":"123456"`,
	} {
		if _, ok := parse([]byte(data), 300); ok {
			t.Errorf("accepted %q", data)
		}
	}
}

func TestRejectNestedAndReusedCredentials(t *testing.T) {
	for _, input := range []string{
		`{"v":1,"op":{"op":"join"},"room":"123456"}`,
		`{"v":1,"op":1,"room":"123456"}`,
		`{"v":1,"op":"register","route_id":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","register_token":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","dial_token_hash":"Zmh6rfhivXdsj8GLjp-OIAiXFIVu4jOzkCpZHQ1fKSU"}`,
	} {
		if _, ok := parse([]byte(input), 300); ok {
			t.Errorf("accepted %s", input)
		}
	}
}
