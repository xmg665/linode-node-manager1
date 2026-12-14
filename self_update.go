package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const updateBinaryName = "linode-node-manager"

// UpdateState is the progress of an online update, shown in the panel.
type UpdateState struct {
	Status    string    `json:"status"` // idle, downloading, restarting, failed
	Version   string    `json:"version,omitempty"`
	Message   string    `json:"message,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type releaseInfo struct {
	Tag       string `json:"tag_name"`
	Name      string `json:"name"`
	Body      string `json:"body"`
	HTMLURL   string `json:"html_url"`
	Published string `json:"published_at"`
	Draft     bool   `json:"draft"`
	Pre       bool   `json:"prerelease"`
	Assets    []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

func updateDir() string  { return env("UPDATE_DIR", "/data/bin") }
func updateRepo() string { return env("UPDATE_REPO", "xmg665/linode-node-manager1") }
func updateAssetName() string {
	return "linode-node-manager-linux-" + runtime.GOARCH + ".tar.gz"
}

// parseVersion accepts vX.Y.Z only.
func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	if !strings.HasPrefix(v, "v") {
		return out, false
	}
	parts := strings.Split(v[1:], ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" || (len(p) > 1 && p[0] == '0') {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// newerVersion reports whether a is a valid version strictly newer than b.
func newerVersion(a, b string) bool {
	x, ok := parseVersion(a)
	if !ok {
		return false
	}
	y, ok := parseVersion(b)
	if !ok {
		return true
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

// handleVersionFlag lets the updater verify a downloaded binary before use.
func handleVersionFlag() {
	if len(os.Args) == 2 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(appVersion)
		os.Exit(0)
	}
}

// execInstalledUpdate switches to a binary installed by the online updater
// when it is newer than this one. A rebuilt image with a newer version keeps
// running its own binary, so an old download never overrides it.
func execInstalledUpdate() {
	if os.Getenv("LNM_DISABLE_SELF_UPDATE") == "true" {
		return
	}
	dir := updateDir()
	raw, err := os.ReadFile(filepath.Join(dir, "VERSION"))
	if err != nil {
		return
	}
	installed := strings.TrimSpace(string(raw))
	if !newerVersion(installed, appVersion) {
		return
	}
	path := filepath.Join(dir, updateBinaryName)
	self, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	if self == path {
		return
	}
	if info, err := os.Stat(path); err != nil || info.Mode()&0o111 == 0 {
		return
	}
	log.Printf("online update: starting installed %s (image has %s)", installed, appVersion)
	if err := syscall.Exec(path, os.Args, os.Environ()); err != nil {
		log.Printf("online update: cannot start %s, keeping %s: %v", installed, appVersion, err)
	}
}

func trustedUpdateHost(host string, extra []string) bool {
	host = strings.ToLower(host)
	for _, h := range extra {
		if host == h {
			return true
		}
	}
	return host == "github.com" || host == "api.github.com" || host == "objects.githubusercontent.com" || host == "release-assets.githubusercontent.com" || host == "codeload.github.com"
}

func (s *Server) updateHTTP() *http.Client {
	var transport http.RoundTripper = http.DefaultTransport.(*http.Transport).Clone()
	if s.updateTransport != nil {
		transport = s.updateTransport
	}
	return &http.Client{Transport: transport, Timeout: 5 * time.Minute, CheckRedirect: s.checkUpdateRedirect}
}
func (s *Server) checkUpdateRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > 5 {
		return errors.New("too many redirects")
	}
	if req.URL.Scheme != "https" || !trustedUpdateHost(req.URL.Hostname(), s.updateHosts) {
		return errors.New("更新下载被重定向到非 GitHub 地址，已拒绝")
	}
	return nil
}

func (s *Server) updateGet(ctx context.Context, raw string, limit int64) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !trustedUpdateHost(u.Hostname(), s.updateHosts) {
		return nil, errors.New("更新地址不是 GitHub HTTPS 地址")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "linode-node-manager/"+appVersion)
	resp, err := s.updateHTTP().Do(req)
	if err != nil {
		return nil, fmt.Errorf("无法连接 GitHub：%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, errors.New("GitHub 上还没有发行版（Release）")
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub 返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("下载内容超过大小限制")
	}
	return body, nil
}

func (s *Server) latestRelease(ctx context.Context) (releaseInfo, error) {
	base := strings.TrimRight(env("UPDATE_API_BASE_URL", "https://api.github.com"), "/")
	body, err := s.updateGet(ctx, base+"/repos/"+updateRepo()+"/releases/latest", 1<<20)
	if err != nil {
		return releaseInfo{}, err
	}
	var rel releaseInfo
	if json.Unmarshal(body, &rel) != nil || rel.Tag == "" {
		return rel, errors.New("GitHub 发行版信息无效")
	}
	if _, ok := parseVersion(rel.Tag); !ok {
		return rel, fmt.Errorf("最新发行版标签 %s 不是 vX.Y.Z 格式", rel.Tag)
	}
	return rel, nil
}

func releaseAsset(rel releaseInfo, name string) string {
	for _, a := range rel.Assets {
		if a.Name == name {
			return a.URL
		}
	}
	return ""
}

func (s *Server) currentUpdateState() UpdateState {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	if s.updateState.Status == "" {
		return UpdateState{Status: "idle"}
	}
	return s.updateState
}
func (s *Server) setUpdateState(status, version, message string) {
	s.updateMu.Lock()
	s.updateState = UpdateState{Status: status, Version: version, Message: message, UpdatedAt: time.Now().UTC()}
	s.updateMu.Unlock()
}

// maintenanceLock blocks paid operations, installs and IP changes while the
// panel replaces its binary or its stored configuration.
func (s *Server) maintenanceLock() (func(), error) {
	if !s.refillMu.TryLock() {
		return nil, errors.New("补号、安装或换 IP 正在运行，请等待完成后再操作")
	}
	s.mu.RLock()
	for _, job := range s.jobs {
		if job.Status == "queued" || job.Status == "running" {
			s.mu.RUnlock()
			s.refillMu.Unlock()
			return nil, errors.New("有安装、开机或换 IP 任务正在运行，请等待完成后再操作")
		}
	}
	s.mu.RUnlock()
	s.refillTasksMu.Lock()
	runtimes := make([]*refillTaskRuntime, 0, len(s.refillTasks))
	for _, rt := range s.refillTasks {
		runtimes = append(runtimes, rt)
	}
	s.refillTasksMu.Unlock()
	locked := []*refillTaskRuntime{}
	s.maintenance.Store(true)
	release := func() {
		for _, rt := range locked {
			rt.mu.Unlock()
		}
		s.maintenance.Store(false)
		s.refillMu.Unlock()
	}
	for _, rt := range runtimes {
		if !rt.mu.TryLock() {
			release()
			return nil, errors.New("补机任务正在检查或运行，请先暂停后再操作")
		}
		locked = append(locked, rt)
	}
	if s.credentials != nil {
		tasks, err := s.listRefillTasks()
		if err != nil {
			release()
			return nil, err
		}
		for _, task := range tasks {
			if task.QueuedAction != "" {
				release()
				return nil, fmt.Errorf("补机任务 %s 有排队中的操作，请先暂停", task.Name)
			}
		}
	}
	return release, nil
}

func (s *Server) systemUpdateAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		out := map[string]any{"current": appVersion, "arch": runtime.GOARCH, "repo": updateRepo(), "state": s.currentUpdateState()}
		if r.URL.Query().Get("check") == "true" {
			ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
			defer cancel()
			rel, err := s.latestRelease(ctx)
			if err != nil {
				out["error"] = err.Error()
			} else {
				out["latest"] = rel.Tag
				out["notes"] = rel.Body
				out["release_url"] = rel.HTMLURL
				out["published_at"] = rel.Published
				out["update_available"] = newerVersion(rel.Tag, appVersion)
				out["asset_ready"] = releaseAsset(rel, updateAssetName()) != "" && releaseAsset(rel, "SHA256SUMS") != ""
			}
		}
		send(w, 200, out)
		return
	}
	var in struct {
		Version string `json:"version"`
		Confirm bool   `json:"confirm"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in) != nil || !in.Confirm {
		fail(w, 400, "请确认更新：更新期间面板会自动重启约 10 秒")
		return
	}
	if state := s.currentUpdateState(); state.Status == "downloading" || state.Status == "restarting" {
		fail(w, 409, "更新正在进行")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	rel, err := s.latestRelease(ctx)
	cancel()
	if err != nil {
		fail(w, 502, err.Error())
		return
	}
	if rel.Tag != in.Version {
		fail(w, 409, "最新版本已变化，请重新检查更新")
		return
	}
	if !newerVersion(rel.Tag, appVersion) {
		fail(w, 409, "当前已是最新版本")
		return
	}
	assetURL, sumsURL := releaseAsset(rel, updateAssetName()), releaseAsset(rel, "SHA256SUMS")
	if assetURL == "" || sumsURL == "" {
		fail(w, 409, "发行版缺少 "+updateAssetName()+" 或 SHA256SUMS")
		return
	}
	unlock, err := s.maintenanceLock()
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	s.setUpdateState("downloading", rel.Tag, "正在下载并校验 "+rel.Tag)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		path, err := s.installRelease(ctx, rel.Tag, assetURL, sumsURL)
		if err != nil {
			unlock()
			s.setUpdateState("failed", rel.Tag, err.Error())
			return
		}
		s.setUpdateState("restarting", rel.Tag, "已安装 "+rel.Tag+"，正在重启面板")
		time.Sleep(time.Second) // let the browser read the restarting state
		restart := s.restartInto
		if restart == nil {
			restart = func(path string) error {
				args := append([]string{path}, os.Args[1:]...)
				return syscall.Exec(path, args, os.Environ())
			}
		}
		if err := restart(path); err != nil {
			unlock()
			s.setUpdateState("failed", rel.Tag, "新版本已下载，但重启失败："+err.Error()+"；可手动重启容器")
		}
	}()
	send(w, 202, map[string]any{"status": "downloading", "version": rel.Tag})
}

func parseSHA256Sums(body []byte, name string) (string, error) {
	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name {
			if sum, err := hex.DecodeString(fields[0]); err == nil && len(sum) == sha256.Size {
				return strings.ToLower(fields[0]), nil
			}
		}
	}
	return "", errors.New("SHA256SUMS 中没有 " + name + " 的校验值")
}

func extractBinary(archive []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, errors.New("更新包不是有效的 tar.gz")
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return nil, errors.New("更新包中没有 " + updateBinaryName)
		}
		if err != nil {
			return nil, errors.New("更新包损坏")
		}
		if header.Typeflag == tar.TypeReg && filepath.Base(header.Name) == updateBinaryName {
			if header.Size <= 0 || header.Size > 200<<20 {
				return nil, errors.New("更新包中的程序大小异常")
			}
			return io.ReadAll(io.LimitReader(tr, header.Size))
		}
	}
}

// installRelease downloads, verifies and installs a release, returning the
// path of the new binary. The running binary is never modified.
func (s *Server) installRelease(ctx context.Context, tag, assetURL, sumsURL string) (string, error) {
	sums, err := s.updateGet(ctx, sumsURL, 64<<10)
	if err != nil {
		return "", err
	}
	want, err := parseSHA256Sums(sums, updateAssetName())
	if err != nil {
		return "", err
	}
	archive, err := s.updateGet(ctx, assetURL, 200<<20)
	if err != nil {
		return "", err
	}
	got := sha256.Sum256(archive)
	if hex.EncodeToString(got[:]) != want {
		return "", errors.New("更新包 SHA256 校验失败，已放弃更新")
	}
	binary, err := extractBinary(archive)
	if err != nil {
		return "", err
	}
	dir := updateDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("无法创建更新目录 %s：%w", dir, err)
	}
	tmp := filepath.Join(dir, "."+updateBinaryName+".new")
	if err := os.WriteFile(tmp, binary, 0o755); err != nil {
		return "", fmt.Errorf("无法写入更新目录 %s：%w", dir, err)
	}
	defer os.Remove(tmp)
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	output, err := exec.CommandContext(check, tmp, "-version").Output()
	if err != nil || strings.TrimSpace(string(output)) != tag {
		return "", fmt.Errorf("新程序自检失败（期望 %s），已放弃更新", tag)
	}
	path := filepath.Join(dir, updateBinaryName)
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	versionTmp := filepath.Join(dir, ".VERSION.new")
	if err := os.WriteFile(versionTmp, []byte(tag+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(versionTmp, filepath.Join(dir, "VERSION")); err != nil {
		return "", err
	}
	return path, nil
}
