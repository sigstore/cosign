package tracing

import (
	"context"
	"net/http"
)

// ActiveCtx holds the context with the active span so that HTTP requests
// created without context (e.g. inside sigstore-go) can inherit trace context.
var ActiveCtx context.Context

// BaseTransport holds the *http.Transport that http.DefaultTransport was
// built on before the tracing wrapper was installed. Code that needs to
// clone and configure the default transport (e.g. go-containerregistry
// clients) must use this instead of type-asserting http.DefaultTransport,
// which panics when the tracingTransport wrapper is active.
var BaseTransport *http.Transport

// SetBaseTransport records the plain *http.Transport underlying
// http.DefaultTransport before the tracing wrapper replaces it.
func SetBaseTransport(rt http.RoundTripper) {
	if t, ok := rt.(*http.Transport); ok {
		BaseTransport = t
	}
}
