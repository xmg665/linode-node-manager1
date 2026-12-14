package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIPChangeRecordsArePrunedAndListedByTime(t *testing.T) {
	s, _ := newRefillTestServer(t)
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixNano()
	// Unfinished helper and running jobs must survive pruning.
	keepHelper := &IPChange{Job: Job{ID: "ip-" + strconv.FormatInt(base, 36), Kind: "ip_change", Status: "failed"}, HelperID: 9}
	if err := s.saveIPChange(keepHelper); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= ipChangeRecordsKept+20; i++ {
		prefix := "ip-"
		if i%2 == 0 {
			prefix = "ip-boot-"
		}
		op := &IPChange{Job: Job{ID: prefix + strconv.FormatInt(base+int64(i)*int64(time.Second), 36), Kind: "ip_change", Status: "failed"}}
		if err := s.saveIPChange(op); err != nil {
			t.Fatal(err)
		}
	}
	s.pruneIPChangeRecords()
	count := 0
	s.credentials.mu.RLock()
	for key := range s.credentials.accounts {
		if len(key) > 7 && key[:7] == "ip-job-" {
			count++
		}
	}
	s.credentials.mu.RUnlock()
	if count != ipChangeRecordsKept+1 {
		t.Fatalf("records after prune = %d", count)
	}
	if _, err := s.loadIPChange(keepHelper.Job.ID); err != nil {
		t.Fatal("record with uncleaned helper was pruned")
	}
	rec := httptest.NewRecorder()
	s.ipChangeListAPI(rec, httptest.NewRequest("GET", "/api/ip-changes", nil))
	var out struct {
		Jobs []Job `json:"jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Jobs) != 20 {
		t.Fatalf("list %d %v", len(out.Jobs), err)
	}
	newest := "ip-boot-" + strconv.FormatInt(base+int64(ipChangeRecordsKept+20)*int64(time.Second), 36)
	if out.Jobs[0].ID != newest {
		t.Fatalf("newest job first: got %s want %s", out.Jobs[0].ID, newest)
	}
}

func TestRefillOwnedAccountAndInstanceCannotBeDeleted(t *testing.T) {
	s, ids := newRefillTestServer(t)
	st := RefillState{TaskID: defaultRefillTask, Config: refillTestConfig(ids), Stage: "ready", CurrentAccount: ids[0], CurrentID: 42}
	if err := s.saveRefill(&st, ""); err != nil {
		t.Fatal(err)
	}
	h := newHandler(s)
	req := httptest.NewRequest("DELETE", "/api/accounts/"+ids[1], nil)
	req.Header.Set("Authorization", "Bearer ci-admin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("queued account delete = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := s.accountToken(ids[1]); err != nil {
		t.Fatal("queued account was removed")
	}
	deleted := false
	s.linodeHook = func(_ context.Context, _, method, _ string, _ io.Reader) ([]byte, int, error) {
		if method == "DELETE" {
			deleted = true
		}
		return []byte("{}"), 200, nil
	}
	req = httptest.NewRequest("DELETE", fmt.Sprintf("/api/instances/42?account_id=%s&confirm_id=42", ids[0]), nil)
	req.Header.Set("Authorization", "Bearer ci-admin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || deleted {
		t.Fatalf("current refill instance delete = %d deleted=%v %s", rec.Code, deleted, rec.Body.String())
	}
}

func TestRefillShutdownPolicyNeverStopsTheNewInstance(t *testing.T) {
	s, ids := newRefillTestServer(t)
	st := RefillState{Config: refillTestConfig(ids), CurrentAccount: ids[1], CurrentID: 20, Pending: &RefillPending{Account: ids[1], ID: 20, Label: "candidate", Password: "strong-test-password"}}
	st.Config.OldPolicy = "shutdown"
	shutdowns := 0
	s.linodeHook = func(_ context.Context, _ string, method, path string, _ io.Reader) ([]byte, int, error) {
		if method == "POST" && strings.HasSuffix(path, "/shutdown") {
			shutdowns++
			return []byte(`{}`), 200, nil
		}
		switch path {
		case "/linode/instances/20":
			return []byte(`{"id":20,"label":"candidate","region":"us-east","status":"running","ipv4":["192.0.2.20"]}`), 200, nil
		case "/account":
			return []byte(`{"balance":-100,"balance_uninvoiced":0}`), 200, nil
		}
		return nil, 500, errors.New("unexpected request")
	}
	s.sshRun = func(context.Context, string, string) (string, error) { return "", nil }
	s.refillWaitPort = func(ctx context.Context, account string, id, port int) (Instance, error) {
		return s.ipInstance(ctx, account, id)
	}
	if err := s.finishRefill(refillContext(context.Background()), &st); err != nil {
		t.Fatal(err)
	}
	if shutdowns != 0 || len(st.Retired) != 0 || st.CurrentID != 20 || st.Pending != nil {
		t.Fatalf("shutdowns=%d retired=%v current=%d", shutdowns, st.Retired, st.CurrentID)
	}
}

func TestInterruptedIPChangeRecordsArePruned(t *testing.T) {
	s, _ := newRefillTestServer(t)
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixNano()
	for i := 0; i < ipChangeRecordsKept+5; i++ {
		op := &IPChange{Job: Job{ID: "ip-" + strconv.FormatInt(base+int64(i), 36), Kind: "ip_change", Status: "running"}}
		if err := s.saveIPChange(op); err != nil {
			t.Fatal(err)
		}
	}
	s.mu.Lock()
	s.jobs = map[string]Job{} // simulate a restart: nothing is live
	s.mu.Unlock()
	s.pruneIPChangeRecords()
	count := 0
	for key := range s.credentials.accounts {
		if strings.HasPrefix(key, "ip-job-") {
			count++
		}
	}
	if count != ipChangeRecordsKept {
		t.Fatalf("interrupted records kept: %d", count)
	}
}
