package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type updateRoundTrip func(*http.Request) (*http.Response, error)

func (f updateRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fakeRelease(t *testing.T, tag string) []byte {
	t.Helper()
	script := []byte("#!/bin/sh\necho " + tag + "\n")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "./linode-node-manager", Mode: 0o755, Size: int64(len(script)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	tw.Write(script)
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func updateTestServer(t *testing.T, tag string, corrupt bool) (*Server, chan string) {
	t.Helper()
	t.Setenv("ADMIN_TOKEN", "ci-admin")
	t.Setenv("UPDATE_DIR", t.TempDir())
	t.Setenv("UPDATE_REPO", "owner/repo")
	archive := fakeRelease(t, tag)
	sum := sha256.Sum256(archive)
	if corrupt {
		sum[0] ^= 0xff
	}
	asset := updateAssetName()
	release, _ := json.Marshal(map[string]any{"tag_name": tag, "body": "notes", "assets": []map[string]any{
		{"name": asset, "browser_download_url": "https://github.com/owner/repo/releases/download/" + tag + "/" + asset},
		{"name": "SHA256SUMS", "browser_download_url": "https://github.com/owner/repo/releases/download/" + tag + "/SHA256SUMS"},
	}})
	s := testServer(http.DefaultClient)
	s.updateTransport = updateRoundTrip(func(r *http.Request) (*http.Response, error) {
		body := []byte("not found")
		status := 404
		switch {
		case r.URL.Host == "api.github.com" && r.URL.Path == "/repos/owner/repo/releases/latest":
			body, status = release, 200
		case strings.HasSuffix(r.URL.Path, "/SHA256SUMS"):
			body, status = []byte(hex.EncodeToString(sum[:])+"  "+asset+"\n"), 200
		case strings.HasSuffix(r.URL.Path, "/"+asset):
			body, status = archive, 200
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, Request: r}, nil
	})
	restarted := make(chan string, 1)
	s.restartInto = func(path string) error { restarted <- path; return nil }
	return s, restarted
}

func waitUpdate(t *testing.T, s *Server) UpdateState {
	t.Helper()
	for i := 0; i < 100; i++ {
		state := s.currentUpdateState()
		if state.Status == "failed" || state.Status == "restarting" {
			time.Sleep(1200 * time.Millisecond)
			return s.currentUpdateState()
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("update did not finish")
	return UpdateState{}
}

func TestVersionCompare(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{{"v1.2.0", "v1.1.9", true}, {"v1.10.0", "v1.9.0", true}, {"v1.0.0", "v1.0.0", false}, {"v0.9.0", "v1.0.0", false}, {"v1.0", "v0.1.0", false}, {"1.2.0", "v0.1.0", false}, {"v1.0.0", "dev", true}} {
		if got := newerVersion(tc.a, tc.b); got != tc.want {
			t.Errorf("newerVersion(%s,%s)=%v", tc.a, tc.b, got)
		}
	}
}

func TestOnlineUpdateVerifiesAndRestarts(t *testing.T) {
	s, restarted := updateTestServer(t, "v9.0.0", false)
	h := newHandler(s)
	w := apiRequest(h, "GET", "/api/system/update?check=true", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"update_available":true`) || !strings.Contains(w.Body.String(), `"asset_ready":true`) {
		t.Fatal(w.Body.String())
	}
	if w = apiRequest(h, "POST", "/api/system/update", `{"version":"v9.0.0"}`); w.Code != 400 {
		t.Fatal("update without confirmation accepted")
	}
	if w = apiRequest(h, "POST", "/api/system/update", `{"version":"v8.0.0","confirm":true}`); w.Code != 409 {
		t.Fatal("stale version accepted")
	}
	if w = apiRequest(h, "POST", "/api/system/update", `{"version":"v9.0.0","confirm":true}`); w.Code != 202 {
		t.Fatal(w.Body.String())
	}
	var path string
	select {
	case path = <-restarted:
	case <-time.After(10 * time.Second):
	}
	state := s.currentUpdateState()
	want := filepath.Join(os.Getenv("UPDATE_DIR"), updateBinaryName)
	if state.Status != "restarting" || path != want {
		t.Fatalf("state=%+v restarted=%q", state, path)
	}
	version, _ := os.ReadFile(filepath.Join(os.Getenv("UPDATE_DIR"), "VERSION"))
	if strings.TrimSpace(string(version)) != "v9.0.0" {
		t.Fatal("VERSION not written")
	}
}

func TestOnlineUpdateRejectsBadChecksumAndBusyPanel(t *testing.T) {
	s, restarted := updateTestServer(t, "v9.0.0", true)
	h := newHandler(s)
	if w := apiRequest(h, "POST", "/api/system/update", `{"version":"v9.0.0","confirm":true}`); w.Code != 202 {
		t.Fatal(w.Body.String())
	}
	state := waitUpdate(t, s)
	if state.Status != "failed" || !strings.Contains(state.Message, "SHA256") || len(restarted) != 0 {
		t.Fatalf("state=%+v", state)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("UPDATE_DIR"), updateBinaryName)); err == nil {
		t.Fatal("unverified binary installed")
	}
	s.jobs["busy"] = Job{ID: "busy", Status: "running"}
	if w := apiRequest(h, "POST", "/api/system/update", `{"version":"v9.0.0","confirm":true}`); w.Code != 409 {
		t.Fatal("update started while a job runs")
	}
}

func TestUpdateRedirectsStayOnGitHub(t *testing.T) {
	s := testServer(http.DefaultClient)
	req, _ := http.NewRequest("GET", "https://evil.example/file", nil)
	if s.checkUpdateRedirect(req, nil) == nil {
		t.Fatal("redirect to untrusted host allowed")
	}
	req, _ = http.NewRequest("GET", "https://objects.githubusercontent.com/file", nil)
	if s.checkUpdateRedirect(req, nil) != nil {
		t.Fatal("GitHub asset redirect refused")
	}
}
