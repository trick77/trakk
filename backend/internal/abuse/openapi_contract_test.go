package abuse

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/legacy"
	"github.com/trick77/ship/kit/ratelimit"

	"github.com/trick77/trakk/backend/api"
)

// The spec has to be valid before anything can be checked against it.
func TestOpenAPISpecIsValid(t *testing.T) {
	if err := loadSpec(t).Validate(context.Background()); err != nil {
		t.Fatalf("openapi.yaml is not a valid OpenAPI document: %v", err)
	}
}

// The real handler's every answer, validated against the spec: a response drifting from what openapi.yaml promises
// fails here rather than in a firewall.
func TestResponsesMatchOpenAPISpec(t *testing.T) {
	doc := loadSpec(t)
	// httptest's host is not a documented server; without them the router matches on the path alone.
	doc.Servers = nil
	router, err := legacy.NewRouter(doc)
	if err != nil {
		t.Fatalf("build router: %v", err)
	}
	cases := []struct {
		name   string
		status int
		set    func(h *Handler)
		auth   fetchAuth
	}{
		{"basic", http.StatusOK, nil, basic("x", testKey)},
		{"bearer", http.StatusOK, nil, bearer(testKey)},
		{"shadow", http.StatusOK, func(h *Handler) { h.Enforce = false }, basic("x", testKey)},
		{"wrong key", http.StatusUnauthorized, nil, basic("x", "nope")},
		{"off", http.StatusNotFound, func(h *Handler) { h.KeyHashes = nil }, basic("x", testKey)},
		{"throttled", http.StatusTooManyRequests, func(h *Handler) {
			h.fetches = ratelimit.NewThrottle(time.Hour, 0)
			fetch(h, basic("x", "nope"))
		}, basic("x", "nope")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := fetchHandler(t)
			listed(t, h.Store, "203.0.113.5/32", "2001:db8:5::/64")
			if c.set != nil {
				c.set(h)
			}
			w := fetch(h, c.auth)
			if w.Code != c.status {
				t.Fatalf("status %d, want %d: %s", w.Code, c.status, w.Body)
			}
			if c.name == "basic" && w.Body.Len() == 0 {
				t.Fatal("empty list: the 200's body was never checked")
			}
			validate(t, router, w)
		})
	}
}

// validate runs one recorded response of GET /api/abusers through the spec, status included.
func validate(t *testing.T, router routers.Router, w *httptest.ResponseRecorder) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/abusers", nil)
	route, pathParams, err := router.FindRoute(req)
	if err != nil {
		t.Fatalf("no route in the spec: %v", err)
	}
	opts := &openapi3filter.Options{IncludeResponseStatus: true,
		AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}
	in := &openapi3filter.RequestValidationInput{Request: req, PathParams: pathParams, Route: route, Options: opts}
	if err := openapi3filter.ValidateRequest(context.Background(), in); err != nil {
		t.Fatalf("request does not match the spec: %v", err)
	}
	out := &openapi3filter.ResponseValidationInput{RequestValidationInput: in, Status: w.Code, Header: w.Header(),
		Options: opts}
	out.SetBodyBytes(w.Body.Bytes())
	if err := openapi3filter.ValidateResponse(context.Background(), out); err != nil {
		t.Errorf("%d does not match the spec: %v\nbody: %s", w.Code, err, w.Body)
	}
}

func loadSpec(t *testing.T) *openapi3.T {
	t.Helper()
	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = false
	doc, err := loader.LoadFromData(api.OpenAPISpec)
	if err != nil {
		t.Fatalf("load openapi.yaml: %v", err)
	}
	return doc
}
