// Package api embeds the abusers list's OpenAPI contract.
package api

import _ "embed"

// OpenAPISpec is the contract as written. Embedded so the contract test validates the real handler's responses
// against it; not served.
//
//go:embed openapi.yaml
var OpenAPISpec []byte
