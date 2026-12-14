package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPBKDF2Vector(t *testing.T) {
	// RFC 7914 section 11 / common PBKDF2-HMAC-SHA256 test vector.
	got := hex.EncodeToString(pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32))
	if got != "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b" {
		t.Fatal(got)
	}
	got = hex.EncodeToString(pbkdf2SHA256([]byte("passwd"), []byte("salt"), 1, 64))
	if got != "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783" {
		t.Fatal(got)
	}
}

func importBody(t *testing.T, file []byte, pass, mode string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"passphrase": pass, "mode": mode, "file": string(file)})
	return string(body)
}

func TestConfigExportImportRoundTrip(t *testing.T) {
	src, ids := newRefillTestServer(t)
	if err := src.saveRootPassword(ids[0], 5, "web", "root-password-123"); err != nil {
		t.Fatal(err)
	}
	if err := src.saveIPChange(&IPChange{Job: Job{ID: "ip-1", Kind: "ip_change", Status: "success"}}); err != nil {
		t.Fatal(err)
	}
	task := RefillState{TaskID: defaultRefillTask, Config: refillTestConfig(ids), Stage: "ip_retry", QueuedAction: "continue"}
	task.Config.Enabled = true
	if err := src.saveRefill(&task, ""); err != nil {
		t.Fatal(err)
	}
	h := newHandler(src)
	if w := apiRequest(h, "POST", "/api/config/export", `{"passphrase":"short"}`); w.Code != 400 {
		t.Fatal("weak passphrase accepted")
	}
	w := apiRequest(h, "POST", "/api/config/export", `{"passphrase":"backup-passphrase-1"}`)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Fatal(w.Code, w.Body.String())
	}
	file := w.Body.Bytes()
	if strings.Contains(string(file), "root-password-123") || strings.Contains(string(file), "secret") {
		t.Fatal("export contains plaintext secrets")
	}

	dst, _ := newRefillTestServer(t)
	dh := newHandler(dst)
	if w := apiRequest(dh, "POST", "/api/config/import", importBody(t, file, "wrong-passphrase-1", "replace")); w.Code != 400 {
		t.Fatal("wrong passphrase accepted")
	}
	// The destination has accounts named first/second with other IDs.
	if w := apiRequest(dh, "POST", "/api/config/import", importBody(t, file, "backup-passphrase-1", "merge")); w.Code != 409 {
		t.Fatal("conflicting account names merged", w.Body.String())
	}
	w = apiRequest(dh, "POST", "/api/config/import", importBody(t, file, "backup-passphrase-1", "replace"))
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if token, err := dst.accountToken(ids[0]); err != nil || token != strings.Repeat("first", 15) {
		t.Fatal("account not imported")
	}
	if password, ok := dst.credentials.token(ids[0] + "/5"); !ok || password != "root-password-123" {
		t.Fatal("root password not imported")
	}
	if _, err := dst.loadIPChange("ip-1"); err == nil {
		t.Fatal("IP-change history should not be exported")
	}
	imported, err := dst.loadRefill()
	if err != nil || imported.Config.Enabled || imported.QueuedAction != "" || imported.Stage != "paused" {
		t.Fatalf("imported refill task not disabled: %+v %v", imported, err)
	}
	backups, _ := filepath.Glob(filepath.Join(filepath.Dir(dst.credentials.file), "backups", "*.enc"))
	if len(backups) != 2 {
		t.Fatal("pre-import backup missing", backups)
	}
	// Same IDs now exist, so a merge of the same file succeeds.
	if w := apiRequest(dh, "POST", "/api/config/import", importBody(t, file, "backup-passphrase-1", "merge")); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if _, err := os.Stat(dst.accounts.file); err != nil {
		t.Fatal(err)
	}
}

func TestConfigImportRefusedWhileBusy(t *testing.T) {
	s, _ := newRefillTestServer(t)
	w := apiRequest(newHandler(s), "POST", "/api/config/export", `{"passphrase":"backup-passphrase-1"}`)
	s.jobs["busy"] = Job{ID: "busy", Status: "running"}
	if r := apiRequest(newHandler(s), "POST", "/api/config/import", importBody(t, w.Body.Bytes(), "backup-passphrase-1", "replace")); r.Code != 409 {
		t.Fatal("import ran while a job is running")
	}
}

func setPool(t *testing.T, s *Server, entries []poolProxy) {
	t.Helper()
	raw, _ := json.Marshal(entries)
	if err := s.saveRootPassword("proxy-pool", 0, "Proxy pool", string(raw)); err != nil {
		t.Fatal(err)
	}
}

func TestConfigMergeKeepsLocalPoolDefaultTaskAndProxyOwnership(t *testing.T) {
	src, _ := newRefillTestServer(t)
	srcAccount, err := src.accounts.add("remote-only", strings.Repeat("r", 30))
	if err != nil {
		t.Fatal(err)
	}
	setPool(t, src, []poolProxy{{ID: "pa", Name: "A", URL: "http://a.example:8080"}})
	if err := src.saveProxyConfig(srcAccount.ID, "pool:pa"); err != nil {
		t.Fatal(err)
	}
	remoteTask := RefillState{TaskID: defaultRefillTask, Name: "remote", Stage: "idle", Config: defaultRefillConfig()}
	if err := src.saveRefill(&remoteTask, ""); err != nil {
		t.Fatal(err)
	}
	w := apiRequest(newHandler(src), "POST", "/api/config/export", `{"passphrase":"backup-passphrase-1"}`)

	dst, dstIDs := newRefillTestServer(t)
	setPool(t, dst, []poolProxy{{ID: "pl", Name: "Local", URL: "http://local.example:8080"}})
	if err := dst.saveProxyConfig(dstIDs[0], "pool:pl"); err != nil {
		t.Fatal(err)
	}
	// Both fixtures bind "second" to the same endpoint; unbind locally so only
	// the deliberate conflict below is tested.
	if err := dst.clearProxyConfig(dstIDs[1]); err != nil {
		t.Fatal(err)
	}
	localTask := RefillState{TaskID: defaultRefillTask, Name: "local", Stage: "ready", Config: defaultRefillConfig()}
	if err := dst.saveRefill(&localTask, ""); err != nil {
		t.Fatal(err)
	}
	// Rename local accounts so their names do not clash with src's first/second.
	dst.accounts.mu.Lock()
	for id, a := range dst.accounts.accounts {
		a.Name = "local-" + a.Name
		dst.accounts.accounts[id] = a
	}
	dst.accounts.mu.Unlock()
	r := apiRequest(newHandler(dst), "POST", "/api/config/import", importBody(t, w.Body.Bytes(), "backup-passphrase-1", "merge"))
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if url, err := dst.proxyForRequest(dstIDs[0]); err != nil || !strings.Contains(url, "local.example") {
		t.Fatal("local pool binding lost", url, err)
	}
	if url, err := dst.proxyForRequest(srcAccount.ID); err != nil || !strings.Contains(url, "a.example") {
		t.Fatal("imported pool binding missing", url, err)
	}
	if st, _ := dst.loadRefill(); st.Name != "local" {
		t.Fatal("local default task overwritten", st.Name)
	}

	// An import that binds a second account to an endpoint already owned locally is refused.
	setPool(t, src, []poolProxy{{ID: "pa", Name: "A", URL: "http://local.example:8080"}})
	w = apiRequest(newHandler(src), "POST", "/api/config/export", `{"passphrase":"backup-passphrase-1"}`)
	if r := apiRequest(newHandler(dst), "POST", "/api/config/import", importBody(t, w.Body.Bytes(), "backup-passphrase-1", "merge")); r.Code != 409 {
		t.Fatal("shared proxy endpoint imported", r.Code, r.Body.String())
	}
}
