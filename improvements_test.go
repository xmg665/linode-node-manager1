package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestManualOperationsOnlyWaitForTheirOwnAccount(t *testing.T) {
	s, ids := newRefillTestServer(t)
	h := newHandler(s)
	s.linodeHook = func(context.Context, string, string, string, io.Reader) ([]byte, int, error) {
		return []byte(`{}`), 200, nil
	}
	s.skipBootTuning = true
	s.markRefillBusy(map[string]bool{ids[0]: true}, 1)
	if w := apiRequest(h, "POST", "/api/instances/7/shutdown?account_id="+ids[0], "{}"); w.Code != 409 {
		t.Fatal("operation on the busy account allowed", w.Code)
	}
	if w := apiRequest(h, "POST", "/api/instances/7/shutdown?account_id="+ids[1], "{}"); w.Code != 200 {
		t.Fatal("unrelated account blocked", w.Code, w.Body.String())
	}
	s.markRefillBusy(map[string]bool{ids[0]: true}, -1)
	if w := apiRequest(h, "POST", "/api/instances/7/shutdown?account_id="+ids[0], "{}"); w.Code != 200 {
		t.Fatal("account still blocked after task ended", w.Code)
	}
	s.maintenance.Store(true)
	if w := apiRequest(h, "POST", "/api/instances/7/shutdown?account_id="+ids[1], "{}"); w.Code != 409 {
		t.Fatal("operation allowed during maintenance")
	}
	s.maintenance.Store(false)
}

func TestRefillQueueIgnoresJobsOnOtherAccounts(t *testing.T) {
	s, ids := newRefillTestServer(t)
	st := RefillState{TaskID: defaultRefillTask, Config: refillTestConfig([]string{ids[0]}), Stage: "queued", QueuedAction: "probe", QueuedAt: time.Now().UTC()}
	if err := s.saveRefill(&st, ""); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.jobs["other"] = Job{ID: "other", AccountID: ids[1], Status: "running"}
	s.jobs["mine"] = Job{ID: "mine", AccountID: ids[0], Status: "running"}
	s.mu.Unlock()
	if !s.jobsBusyFor(refillTaskAccounts(st)) {
		t.Fatal("a job on the task's account must hold it back")
	}
	s.mu.Lock()
	delete(s.jobs, "mine")
	s.mu.Unlock()
	if s.jobsBusyFor(refillTaskAccounts(st)) {
		t.Fatal("a job on another account held the task back")
	}
}

func TestJobsPersistAcrossRestartAndArePruned(t *testing.T) {
	t.Setenv("JOBS_FILE", filepath.Join(t.TempDir(), "jobs.json"))
	s := testServer(http.DefaultClient)
	now := time.Now()
	old := strconv.FormatInt(now.Add(-8*24*time.Hour).UnixNano(), 36)
	s.jobs[old] = Job{ID: old, Status: "success"}
	for i := 0; i < jobsKept+10; i++ {
		id := strconv.FormatInt(now.Add(-time.Duration(i)*time.Minute).UnixNano(), 36)
		s.jobs[id] = Job{ID: id, Status: "success"}
	}
	running := "boot-" + strconv.FormatInt(now.Add(-30*24*time.Hour).UnixNano(), 36)
	s.jobs[running] = Job{ID: running, Status: "running", Log: "started"}
	s.saveJobs(nil)
	if len(s.jobs) != jobsKept+1 {
		t.Fatalf("in-memory jobs after prune: %d", len(s.jobs))
	}
	if _, ok := s.jobs[old]; ok {
		t.Fatal("week-old job kept")
	}
	restarted := testServer(http.DefaultClient)
	restarted.loadJobs()
	if len(restarted.jobs) != jobsKept+1 || restarted.jobs[running].Status != "interrupted" {
		t.Fatalf("restored %d jobs, running status %q", len(restarted.jobs), restarted.jobs[running].Status)
	}
	if info, err := os.Stat(os.Getenv("JOBS_FILE")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("jobs file missing or not private", err)
	}
}

func TestClientIPTrustsOnlyLocalProxies(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "172.18.0.3:5000"
	r.Header.Set("X-Forwarded-For", "10.0.0.9, 203.0.113.8")
	if got := clientIP(r); got != "203.0.113.8" {
		t.Fatal(got)
	}
	r.RemoteAddr = "198.51.100.1:5000"
	if got := clientIP(r); got != "198.51.100.1" {
		t.Fatal("forwarded header trusted from a public address:", got)
	}
}

func TestBrowserLoginRateLimit(t *testing.T) {
	t.Setenv("ADMIN_USERNAME", "operator")
	t.Setenv("ADMIN_PASSWORD", "very-strong-test-password")
	h := newHandler(testServer(http.DefaultClient))
	post := func(password string) int {
		r := httptest.NewRequest("POST", "/login", strings.NewReader("username=operator&password="+password))
		r.Host = "panel.example.com"
		r.RemoteAddr = "203.0.113.20:1000"
		r.Header.Set("Origin", "https://panel.example.com")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < loginFailLimit; i++ {
		if code := post("wrong"); code != 401 {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if code := post("very-strong-test-password"); code != 429 {
		t.Fatal("no rate limit after repeated failures")
	}
}

func TestHeartbeatPingsConfiguredURL(t *testing.T) {
	var pings atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { pings.Add(1) }))
	defer srv.Close()
	t.Setenv("HEARTBEAT_URL", srv.URL+"/ping")
	s := testServer(srv.Client())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.heartbeat(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for pings.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if pings.Load() == 0 {
		t.Fatal("heartbeat URL not pinged")
	}
}
