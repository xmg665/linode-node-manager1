package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	configFormat     = "lnm-config"
	configIterations = 310000
)

// configBundle is the exported file. The payload holds every stored secret
// (Linode tokens, proxies, root passwords, DNS keys), so it is always
// encrypted with a passphrase that is not stored anywhere.
type configBundle struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	AppVersion string `json:"app_version"`
	CreatedAt  string `json:"created_at"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Data       []byte `json:"data"`
}
type configPayload struct {
	Accounts    []storedAccount `json:"accounts"`
	Credentials []storedAccount `json:"credentials"`
}

func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	size := prf.Size()
	blocks := (keyLen + size - 1) / size
	out := make([]byte, 0, blocks*size)
	u := make([]byte, size)
	var counter [4]byte
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(counter[:], uint32(block))
		prf.Write(counter[:])
		out = prf.Sum(out)
		t := out[len(out)-size:]
		copy(u, t)
		for n := 2; n <= iterations; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for i := range u {
				t[i] ^= u[i]
			}
		}
	}
	return out[:keyLen]
}

func configGCM(passphrase string, salt []byte, iterations int) (cipher.AEAD, error) {
	key := pbkdf2SHA256([]byte(passphrase), salt, iterations, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func validConfigPassphrase(p string) bool { return len([]rune(p)) >= 12 && len(p) <= 256 }

// exportedCredential leaves out run history and short-lived sessions.
func exportedCredential(key string) bool {
	return !strings.HasPrefix(key, "ip-job-") && !strings.HasPrefix(key, "wp2-session")
}

func storeEntries(store *accountStore, keep func(string) bool) []storedAccount {
	if store == nil {
		return nil
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	out := make([]storedAccount, 0, len(store.accounts))
	for key, value := range store.accounts {
		if keep == nil || keep(key) {
			out = append(out, value)
		}
	}
	return out
}

func encryptConfig(payload configPayload, passphrase string) ([]byte, error) {
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	gcm, err := configGCM(passphrase, salt, configIterations)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	bundle := configBundle{Format: configFormat, Version: 1, AppVersion: appVersion, CreatedAt: time.Now().UTC().Format(time.RFC3339), KDF: "pbkdf2-sha256", Iterations: configIterations, Salt: salt, Nonce: nonce}
	bundle.Data = gcm.Seal(nil, nonce, plain, []byte(configFormat))
	return json.MarshalIndent(bundle, "", "  ")
}

func decryptConfig(raw []byte, passphrase string) (configPayload, error) {
	var bundle configBundle
	var payload configPayload
	if json.Unmarshal(raw, &bundle) != nil || bundle.Format != configFormat || bundle.Version != 1 || bundle.KDF != "pbkdf2-sha256" {
		return payload, errors.New("不是本面板导出的配置文件")
	}
	if bundle.Iterations < 100000 || bundle.Iterations > 5000000 || len(bundle.Salt) < 16 {
		return payload, errors.New("配置文件参数无效")
	}
	gcm, err := configGCM(passphrase, bundle.Salt, bundle.Iterations)
	if err != nil {
		return payload, err
	}
	if len(bundle.Nonce) != gcm.NonceSize() {
		return payload, errors.New("配置文件参数无效")
	}
	plain, err := gcm.Open(nil, bundle.Nonce, bundle.Data, []byte(configFormat))
	if err != nil {
		return payload, errors.New("导入口令错误或配置文件已损坏")
	}
	if json.Unmarshal(plain, &payload) != nil {
		return payload, errors.New("配置内容无效")
	}
	for _, list := range [][]storedAccount{payload.Accounts, payload.Credentials} {
		for _, entry := range list {
			if entry.ID == "" || entry.Name == "" || entry.Token == "" {
				return payload, errors.New("配置中包含不完整的记录")
			}
		}
	}
	return payload, nil
}

// disableImportedRefill makes an imported task inert: it never starts paid
// operations on its own and must be reviewed and re-enabled by hand.
func disableImportedRefill(entry storedAccount) (storedAccount, error) {
	id, ok := storedRefillTask(entry.ID)
	if !ok {
		return entry, nil
	}
	var st RefillState
	if json.Unmarshal([]byte(entry.Token), &st) != nil {
		return entry, errors.New("配置中的补机任务记录损坏")
	}
	st.TaskID = id
	st.Config.Enabled = false
	st.QueuedAction = ""
	st.NextRunAt = time.Time{}
	st.Operation = ""
	switch st.Stage {
	case "idle", "draft", "ready", "exhausted":
	default:
		st.Stage = "paused"
	}
	st.History = append(st.History, RefillEvent{At: time.Now().UTC().Format(time.RFC3339), Message: "从配置备份导入，已停用；请核对实例后再启用"})
	if len(st.History) > 200 {
		st.History = st.History[len(st.History)-200:]
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return entry, err
	}
	entry.Token = string(raw)
	return entry, nil
}

func (s *Server) configExportAPI(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil || s.credentials == nil {
		fail(w, 503, "请先配置 ACCOUNT_ENCRYPTION_KEY 启用加密存储")
		return
	}
	var in struct {
		Passphrase string `json:"passphrase"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || !validConfigPassphrase(in.Passphrase) {
		fail(w, 400, "导出口令至少 12 个字符；导入时需要同一口令")
		return
	}
	payload := configPayload{Accounts: storeEntries(s.accounts, nil), Credentials: storeEntries(s.credentials, exportedCredential)}
	raw, err := encryptConfig(payload, in.Passphrase)
	if err != nil {
		fail(w, 500, "配置导出失败")
		return
	}
	name := "lnm-config-" + time.Now().UTC().Format("20060102-150405") + ".json"
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}

func backupStoreFile(store *accountStore, dir, stamp string) error {
	raw, err := os.ReadFile(store.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, stamp+"-"+filepath.Base(store.file)), raw, 0o600)
}

func (s *Server) configImportAPI(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil || s.credentials == nil {
		fail(w, 503, "请先配置 ACCOUNT_ENCRYPTION_KEY 启用加密存储")
		return
	}
	var in struct {
		Passphrase string `json:"passphrase"`
		Mode       string `json:"mode"`
		File       string `json:"file"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil || decoder.Decode(new(any)) != io.EOF || in.File == "" {
		fail(w, 400, "请选择配置文件")
		return
	}
	if in.Mode != "merge" && in.Mode != "replace" {
		fail(w, 400, "导入方式只支持合并或覆盖")
		return
	}
	payload, err := decryptConfig([]byte(in.File), in.Passphrase)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	for i, entry := range payload.Credentials {
		if payload.Credentials[i], err = disableImportedRefill(entry); err != nil {
			fail(w, 400, err.Error())
			return
		}
	}
	unlock, err := s.maintenanceLock()
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	defer unlock()

	// Lock order matches the rest of the code: accounts, then credentials.
	s.accounts.mu.Lock()
	defer s.accounts.mu.Unlock()
	s.credentials.mu.Lock()
	defer s.credentials.mu.Unlock()

	if in.Mode == "merge" {
		names := map[string]string{}
		for id, a := range s.accounts.accounts {
			names[a.Name] = id
		}
		for _, a := range payload.Accounts {
			if id, ok := names[a.Name]; ok && id != a.ID {
				fail(w, 409, "账号名称 "+a.Name+" 已存在但不是同一个账号；请改名后再合并，或使用覆盖导入")
				return
			}
		}
	}
	backupDir := filepath.Join(filepath.Dir(s.credentials.file), "backups")
	stamp := time.Now().UTC().Format("20060102-150405.000000000")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		fail(w, 500, "无法创建备份目录，未导入")
		return
	}
	if backupStoreFile(s.accounts, backupDir, stamp) != nil || backupStoreFile(s.credentials, backupDir, stamp) != nil {
		fail(w, 500, "导入前备份当前配置失败，未导入")
		return
	}
	oldAccounts, oldCredentials := s.accounts.accounts, s.credentials.accounts
	nextAccounts, nextCredentials := map[string]storedAccount{}, map[string]storedAccount{}
	if in.Mode == "merge" {
		for k, v := range oldAccounts {
			nextAccounts[k] = v
		}
		for k, v := range oldCredentials {
			nextCredentials[k] = v
		}
	} else {
		// IP-change records are not exported; keep them so unfinished helper
		// instances can still be found and cleaned up.
		for k, v := range oldCredentials {
			if strings.HasPrefix(k, "ip-job-") {
				nextCredentials[k] = v
			}
		}
	}
	for _, a := range payload.Accounts {
		nextAccounts[a.ID] = a
	}
	skipped := []string{}
	for _, c := range payload.Credentials {
		if in.Mode == "merge" {
			if c.ID == refillTaskKey(defaultRefillTask) {
				// Every panel has its own default task under the same key.
				if _, exists := oldCredentials[c.ID]; exists {
					skipped = append(skipped, "默认补机任务（保留本机的）")
					continue
				}
			}
			if c.ID == "proxy-pool/0" {
				merged, err := mergeProxyPools(oldCredentials[c.ID].Token, c.Token)
				if err != nil {
					fail(w, 400, err.Error())
					return
				}
				c.Token = merged
			}
		}
		nextCredentials[c.ID] = c
	}
	if err := checkImportedCredentials(nextCredentials); err != nil {
		fail(w, 409, err.Error()+"；未导入")
		return
	}
	s.accounts.accounts = nextAccounts
	if err := s.accounts.saveLocked(); err != nil {
		s.accounts.accounts = oldAccounts
		fail(w, 500, "保存账号失败，配置未改变")
		return
	}
	s.credentials.accounts = nextCredentials
	if err := s.credentials.saveLocked(); err != nil {
		s.credentials.accounts = oldCredentials
		s.accounts.accounts = oldAccounts
		if restoreErr := s.accounts.saveLocked(); restoreErr != nil {
			fail(w, 500, "导入失败且账号恢复失败；备份在 "+backupDir)
			return
		}
		fail(w, 500, "保存配置失败，已恢复原配置")
		return
	}
	s.mu.Lock()
	s.status = map[int]Snapshot{}
	s.accountStatus = map[string]Snapshot{}
	s.mu.Unlock()
	send(w, 200, map[string]any{"imported": true, "mode": in.Mode, "accounts": len(payload.Accounts), "credentials": len(payload.Credentials), "skipped": skipped, "backup": fmt.Sprintf("%s/%s-*", backupDir, stamp)})
}

// mergeProxyPools combines pool entries by ID, so local bindings to entries
// that are not in the imported file keep working.
func mergeProxyPools(local, imported string) (string, error) {
	var mine, theirs []poolProxy
	if local != "" && json.Unmarshal([]byte(local), &mine) != nil {
		return "", errors.New("本机代理池记录损坏，未导入")
	}
	if json.Unmarshal([]byte(imported), &theirs) != nil {
		return "", errors.New("配置文件中的代理池无效")
	}
	index := map[string]int{}
	for i, entry := range mine {
		index[entry.ID] = i
	}
	for _, entry := range theirs {
		if i, ok := index[entry.ID]; ok {
			mine[i] = entry
			continue
		}
		index[entry.ID] = len(mine)
		mine = append(mine, entry)
	}
	raw, err := json.Marshal(mine)
	return string(raw), err
}

// checkImportedCredentials enforces the invariants that normal writes keep:
// one account per proxy endpoint and no two refill tasks owning one account
// or domain.
func checkImportedCredentials(records map[string]storedAccount) error {
	store := &accountStore{accounts: records}
	for endpoint, owners := range proxyOwnershipLocked(store) {
		if len(owners) > 1 {
			return fmt.Errorf("代理 %s 会同时绑定多个账号", endpoint)
		}
	}
	for key, record := range records {
		id, ok := storedRefillTask(key)
		if !ok {
			continue
		}
		var st RefillState
		if json.Unmarshal([]byte(record.Token), &st) != nil {
			return errors.New("补机任务记录损坏")
		}
		st.TaskID = id
		if err := checkRefillOwnersLocked(store, st); err != nil {
			return err
		}
	}
	return nil
}
