package main

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestPerAccountProxyMode(t *testing.T) {
	s, ids := newRefillTestServer(t)
	h := newHandler(s)
	var lastProxy bool
	s.linodeHook = func(ctx context.Context, _, _, _ string, _ io.Reader) ([]byte, int, error) {
		lastProxy, _ = ctx.Value(proxyContextKey{}).(bool)
		return []byte(`{}`), 200, nil
	}
	call := func(useProxy bool) bool {
		_, _, err := s.linodeFor(useProxyContext(context.Background(), useProxy), ids[0], "GET", "/account", nil)
		if err != nil {
			t.Fatal(err)
		}
		return lastProxy
	}
	if !call(true) || call(false) {
		t.Fatal("manual mode must follow the per-operation choice")
	}
	if w := apiRequest(h, "PUT", "/api/linode/proxy?account_id="+ids[0], `{"mode":"always"}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if !call(false) {
		t.Fatal("always mode must use the proxy")
	}
	if w := apiRequest(h, "PUT", "/api/linode/proxy?account_id="+ids[0], `{"enabled":false}`); w.Code != 409 {
		t.Fatal("checkbox changed a non-manual mode")
	}
	if w := apiRequest(h, "PUT", "/api/linode/proxy?account_id="+ids[0], `{"mode":"direct"}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if call(true) {
		t.Fatal("direct mode must not use the proxy")
	}
	// Refill requests stay isolated whatever the account mode says.
	if _, _, err := s.linodeFor(refillContext(context.Background()), ids[0], "GET", "/account", nil); err != nil || !lastProxy {
		t.Fatal("refill request lost proxy isolation", err)
	}
	w := apiRequest(h, "GET", "/api/linode/proxy?account_id="+ids[0], "")
	if !strings.Contains(w.Body.String(), `"mode":"direct"`) {
		t.Fatal(w.Body.String())
	}
	if w := apiRequest(h, "PUT", "/api/linode/proxy?account_id="+ids[0], `{"mode":"bogus"}`); w.Code != 400 {
		t.Fatal("invalid mode accepted")
	}
	if err := s.clearProxyConfig(ids[0]); err != nil || s.proxyMode(ids[0]) != "manual" {
		t.Fatal("removing the proxy should reset the mode")
	}
	if w := apiRequest(h, "PUT", "/api/linode/proxy?account_id="+ids[0], `{"mode":"always"}`); w.Code != 400 {
		t.Fatal("always mode allowed without a bound proxy")
	}
}

func TestBulkUnbindResetsProxyMode(t *testing.T) {
	s, ids := newRefillTestServer(t)
	h := newHandler(s)
	setPool(t, s, []poolProxy{{ID: "p1", Name: "P", URL: "http://pool.example:8080"}})
	if w := apiRequest(h, "PUT", "/api/account-pool/bindings", `{"bindings":[{"account_id":"`+ids[0]+`","proxy_id":"p1"}]}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if w := apiRequest(h, "PUT", "/api/linode/proxy?account_id="+ids[0], `{"mode":"always"}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if w := apiRequest(h, "PUT", "/api/account-pool/bindings", `{"bindings":[{"account_id":"`+ids[0]+`","proxy_id":""}]}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if s.proxyMode(ids[0]) != "manual" {
		t.Fatal("unbinding left the account in always-proxy mode")
	}
}
