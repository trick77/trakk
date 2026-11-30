package apix

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// DecodeStrict decodes b into v, refusing unknown fields and anything after the value. A second value reads as one;
// a stray bracket or junk after the value is a syntax error (wrapped, so errors.As finds the *json.SyntaxError).
func DecodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	_, err := dec.Token()
	switch {
	case err == nil:
		return errors.New("more than one JSON value")
	case !errors.Is(err, io.EOF):
		return fmt.Errorf("invalid JSON after the value: %w", err)
	}
	return nil
}
