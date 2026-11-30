package apix

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A value alone decodes; an unknown field, a second value or a stray closing bracket after it is refused.
func TestDecodeStrict(t *testing.T) {
	type v struct {
		A int `json:"a"`
	}
	var got v
	if err := DecodeStrict([]byte(` {"a": 1} `), &got); err != nil || got.A != 1 {
		t.Fatalf("plain: %v %+v", err, got)
	}
	for _, in := range []string{`{"a": 1, "b": 2}`, `{"a": 1} {}`, `{"a": 1}}`, `{"a": 1}]`, `{"a": 1} x`, ``} {
		if err := DecodeStrict([]byte(in), &v{}); err == nil {
			t.Errorf("%q: accepted", in)
		}
	}
	for _, in := range []string{`{} 1`, `{} {}`, `{} []`} {
		if err := DecodeStrict([]byte(in), &v{}); err == nil || err.Error() != "more than one JSON value" {
			t.Errorf("%q: %v", in, err)
		}
	}
	// No second value there: a syntax error, kept for errors.As.
	for _, in := range []string{`{}}`, `{}]`, `{} x`, `{},`} {
		err := DecodeStrict([]byte(in), &v{})
		var se *json.SyntaxError
		if err == nil || !strings.HasPrefix(err.Error(), "invalid JSON after the value: ") || !errors.As(err, &se) {
			t.Errorf("%q: %v", in, err)
		}
	}
}
