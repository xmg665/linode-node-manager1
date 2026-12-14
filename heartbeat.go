package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"time"
)

// heartbeat lets an outside observer notice that the panel itself is down,
// which the panel cannot report on its own:
//   - HEARTBEAT_URL: pinged every HEARTBEAT_INTERVAL seconds (default 300).
//     Point it at a dead-man's-switch service such as healthchecks.io, which
//     alerts when pings stop.
//   - TG_HEARTBEAT_HOURS: send a "panel is running" Telegram message every N
//     hours; a missing message means the panel or its server is down.
func (s *Server) heartbeat(ctx context.Context) {
	started := time.Now()
	pingURL := env("HEARTBEAT_URL", "")
	if pingURL != "" {
		if u, err := url.Parse(pingURL); err != nil || u.Scheme != "https" || u.Host == "" {
			log.Printf("heartbeat: HEARTBEAT_URL must be an https URL; disabled")
			pingURL = ""
		}
	}
	interval := time.Duration(max(60, number("HEARTBEAT_INTERVAL", 300))) * time.Second
	tgEvery := time.Duration(number("TG_HEARTBEAT_HOURS", 0)) * time.Hour
	if pingURL == "" && tgEvery <= 0 {
		return
	}
	ping := func() {
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(c, "GET", pingURL, nil)
		if err != nil {
			return
		}
		resp, err := s.client.Do(req)
		if err != nil {
			log.Printf("heartbeat: ping failed: %s", safeProxyFailure(err))
			return
		}
		resp.Body.Close()
	}
	report := func() {
		s.mu.RLock()
		running := 0
		for _, job := range s.jobs {
			if jobActive(job) {
				running++
			}
		}
		s.mu.RUnlock()
		s.telegram(fmt.Sprintf("✅ 面板运行正常 · %s · 已运行 %s · 进行中任务 %d", appVersion, time.Since(started).Round(time.Minute), running))
	}
	if pingURL != "" {
		ping()
	}
	nextReport := time.Now().Add(tgEvery)
	ticker := time.NewTicker(interval)
	if pingURL == "" {
		ticker.Reset(time.Minute)
	}
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if pingURL != "" {
				ping()
			}
			if tgEvery > 0 && !now.Before(nextReport) {
				report()
				nextReport = now.Add(tgEvery)
			}
		}
	}
}
