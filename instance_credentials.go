package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Reuse the AES-GCM store in a separate file; IDs include account and instance.
func (s *Server) saveRootPassword(account string, id int, label, password string) error {
	if s.credentials == nil {
		return fmt.Errorf("encrypted credential storage is not configured")
	}
	store := s.credentials
	key := account + "/" + strconv.Itoa(id)
	store.mu.Lock()
	defer store.mu.Unlock()
	old, exists := store.accounts[key]
	store.accounts[key] = storedAccount{ID: key, Name: label, Token: password}
	if err := store.saveLocked(); err != nil {
		if exists {
			store.accounts[key] = old
		} else {
			delete(store.accounts, key)
		}
		return err
	}
	return nil
}
func (s *Server) passwordSaved(account string, id int) bool {
	if s.credentials == nil {
		return false
	}
	_, ok := s.credentials.token(account + "/" + strconv.Itoa(id))
	return ok
}
func (s *Server) instancePassword(w http.ResponseWriter, r *http.Request) {
	account := r.URL.Query().Get("account_id")
	id, err := strconv.Atoi(r.PathValue("id"))
	if account == "" || err != nil || id <= 0 {
		fail(w, 400, "Select an account and valid instance")
		return
	}
	if _, err := s.accountToken(account); err != nil {
		fail(w, 400, "Unknown account")
		return
	}
	if s.credentials == nil {
		fail(w, 503, "Encrypted password storage unavailable")
		return
	}
	password, ok := s.credentials.token(account + "/" + strconv.Itoa(id))
	if !ok {
		fail(w, 404, "No password saved. Linode cannot return existing root passwords.")
		return
	}
	send(w, 200, map[string]string{"root_pass": password})
}

// saveInstancePassword imports a password for an existing instance into the
// manager's encrypted credential store. It does not send the password to Linode.
func (s *Server) saveInstancePassword(w http.ResponseWriter, r *http.Request) {
	account := r.URL.Query().Get("account_id")
	id, err := strconv.Atoi(r.PathValue("id"))
	if account == "" || err != nil || id <= 0 {
		fail(w, 400, "请选择账号和有效实例")
		return
	}
	if _, err := s.accountToken(account); err != nil {
		fail(w, 400, "Linode 账号未配置或已移除")
		return
	}
	if s.credentials == nil {
		fail(w, 503, "加密密码存储未启用，请配置 ACCOUNT_ENCRYPTION_KEY")
		return
	}
	var in struct {
		RootPass string `json:"root_pass"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil || len(in.RootPass) < 12 || len(in.RootPass) > 128 {
		fail(w, 400, "Root 密码长度必须为 12 至 128 个字符")
		return
	}
	body, status, err := s.linodeFor(r.Context(), account, http.MethodGet, "/linode/instances/"+strconv.Itoa(id), nil)
	if err != nil || status != http.StatusOK {
		fail(w, 404, "该账号下找不到此 Linode 实例")
		return
	}
	var instance Instance
	if json.Unmarshal(body, &instance) != nil || instance.ID != id {
		fail(w, 502, "Linode 实例数据格式无效")
		return
	}
	if err := s.saveRootPassword(account, id, instance.Label, in.RootPass); err != nil {
		fail(w, 500, "Root 密码加密保存失败")
		return
	}
	send(w, 200, map[string]any{"password_saved": true, "instance_id": id})
}

func (s *Server) deleteInstance(w http.ResponseWriter, r *http.Request) {
	if !s.refillMu.TryRLock() {
		fail(w, 409, "补号或账户运维正在运行，请等待")
		return
	}
	defer s.refillMu.RUnlock()
	account := r.URL.Query().Get("account_id")
	id, err := strconv.Atoi(r.PathValue("id"))
	if account == "" || err != nil || id <= 0 {
		fail(w, 400, "Select an account and valid instance")
		return
	}
	if r.URL.Query().Get("confirm_id") != strconv.Itoa(id) {
		fail(w, 400, "Confirm the instance ID before permanent deletion")
		return
	}
	if _, err := s.accountToken(account); err != nil {
		fail(w, 400, "Unknown account")
		return
	}
	if s.instanceChangingIP(account, id) {
		fail(w, 409, "原机正在换 IP，请等待")
		return
	}
	if task, err := s.refillInstanceInUse(account, id); err != nil {
		fail(w, 500, err.Error()+"，未删除")
		return
	} else if task != "" {
		fail(w, 409, "该实例是补机任务 "+task+" 的当前或待建实例，未删除；请先在补号页面改绑")
		return
	}
	_, status, err := s.linodeFor(r.Context(), account, "DELETE", "/linode/instances/"+strconv.Itoa(id), nil)
	if err != nil {
		fail(w, 502, "Deletion result unknown. Refresh the instance list before retrying.")
		return
	}
	if status != 200 && status != 204 {
		fail(w, 502, fmt.Sprintf("Linode delete HTTP %d; check permissions and instance state", status))
		return
	}
	warning := ""
	if s.credentials != nil && s.passwordSaved(account, id) {
		if err := s.credentials.remove(account + "/" + strconv.Itoa(id)); err != nil {
			warning = "Instance deleted, but saved password cleanup failed"
		}
	}
	s.mu.Lock()
	delete(s.accountStatus, account+"/"+strconv.Itoa(id))
	if account == "legacy" {
		delete(s.status, id)
	}
	s.mu.Unlock()
	send(w, 200, map[string]any{"deleted": true, "id": id, "warning": strings.TrimSpace(warning)})
}
