package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	jobsKept   = 200
	jobsMaxAge = 7 * 24 * time.Hour
)

func jobsFile() string { return env("JOBS_FILE", "/data/jobs.json") }

// jobTime decodes the creation time encoded in every job ID (base36 UnixNano,
// optionally after a prefix such as "ip-" or "boot-").
func jobTime(id string) time.Time {
	if index := strings.LastIndex(id, "-"); index >= 0 {
		id = id[index+1:]
	}
	value, err := strconv.ParseInt(id, 36, 64)
	if err != nil || value <= 0 {
		return time.Time{}
	}
	return time.Unix(0, value)
}

func jobActive(job Job) bool { return job.Status == "queued" || job.Status == "running" }

// loadJobs restores job history after a restart. Jobs that were still running
// cannot resume, so they are shown as interrupted.
func (s *Server) loadJobs() {
	raw, err := os.ReadFile(jobsFile())
	if err != nil {
		return
	}
	var saved []Job
	if json.Unmarshal(raw, &saved) != nil {
		log.Printf("jobs: %s is invalid, starting with empty history", jobsFile())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, job := range saved {
		if job.ID == "" {
			continue
		}
		if _, exists := s.jobs[job.ID]; exists {
			continue
		}
		if jobActive(job) {
			job.Status = "interrupted"
			job.Log += "\n管理程序重启，任务未自动继续，请核对实例状态。"
		}
		s.jobs[job.ID] = job
	}
}

// pruneJobsLocked drops finished jobs older than a week or beyond the newest
// 200. Running jobs are always kept. Caller holds s.mu.
func (s *Server) pruneJobsLocked(now time.Time) {
	finished := make([]Job, 0, len(s.jobs))
	for id, job := range s.jobs {
		if jobActive(job) {
			continue
		}
		if at := jobTime(id); !at.IsZero() && now.Sub(at) > jobsMaxAge {
			delete(s.jobs, id)
			continue
		}
		finished = append(finished, job)
	}
	if len(finished) <= jobsKept {
		return
	}
	sort.Slice(finished, func(i, j int) bool { return jobTime(finished[i].ID).After(jobTime(finished[j].ID)) })
	for _, job := range finished[jobsKept:] {
		delete(s.jobs, job.ID)
	}
}

// saveJobs prunes the in-memory list and writes it to disk when it changed.
func (s *Server) saveJobs(last []byte) []byte {
	s.mu.Lock()
	s.pruneJobsLocked(time.Now())
	jobs := make([]Job, 0, len(s.jobs))
	for _, job := range s.jobs {
		jobs = append(jobs, job)
	}
	s.mu.Unlock()
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].ID < jobs[j].ID })
	raw, err := json.Marshal(jobs)
	if err != nil || bytes.Equal(raw, last) {
		return last
	}
	path := jobsFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return last
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".jobs-*")
	if err != nil {
		return last
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Chmod(0o600)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		log.Printf("jobs: cannot save history: %v", err)
		return last
	}
	return raw
}

func (s *Server) jobPersister(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	var last []byte
	for {
		select {
		case <-ctx.Done():
			s.saveJobs(last)
			return
		case <-ticker.C:
			last = s.saveJobs(last)
		}
	}
}
