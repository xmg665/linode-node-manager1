package main

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	loginFailLimit  = 5
	loginFailWindow = 15 * time.Minute
	loginBlockFor   = 15 * time.Minute
)

type loginAttempts struct {
	fails        int
	windowStart  time.Time
	blockedUntil time.Time
}

// loginLimiter slows password guessing: 5 wrong passwords from one address
// within 15 minutes block that address for 15 minutes.
type loginLimiter struct {
	mu      sync.Mutex
	clients map[string]*loginAttempts
}

func (s *Server) logins() *loginLimiter {
	s.loginOnce.Do(func() { s.loginLimits = &loginLimiter{clients: map[string]*loginAttempts{}} })
	return s.loginLimits
}

// clientIP uses the socket address, or the last X-Forwarded-For hop when the
// request came through a local reverse proxy such as the bundled Caddy.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsLoopback() || ip.IsPrivate()) {
		if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
			parts := strings.Split(forwarded, ",")
			if last := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); last != nil {
				return last.String()
			}
		}
	}
	return host
}

func (l *loginLimiter) blocked(ip string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if entry := l.clients[ip]; entry != nil && now.Before(entry.blockedUntil) {
		return entry.blockedUntil.Sub(now)
	}
	return 0
}

func (l *loginLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.clients) > 10000 {
		for key, entry := range l.clients {
			if now.After(entry.blockedUntil) && now.Sub(entry.windowStart) > loginFailWindow {
				delete(l.clients, key)
			}
		}
	}
	entry := l.clients[ip]
	if entry == nil || now.Sub(entry.windowStart) > loginFailWindow {
		entry = &loginAttempts{windowStart: now}
		l.clients[ip] = entry
	}
	entry.fails++
	if entry.fails >= loginFailLimit {
		entry.blockedUntil = now.Add(loginBlockFor)
		entry.fails = 0
		entry.windowStart = now
	}
}

func (l *loginLimiter) succeed(ip string) {
	l.mu.Lock()
	delete(l.clients, ip)
	l.mu.Unlock()
}
