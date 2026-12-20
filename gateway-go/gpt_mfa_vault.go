package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"
)

const gptVaultSchema = `
CREATE TABLE IF NOT EXISTS gpt_managed_accounts (
 id BIGSERIAL PRIMARY KEY,
 owner_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 email TEXT NOT NULL,
 note TEXT NOT NULL DEFAULT '',
 secret_nonce BYTEA NOT NULL,
 secret_ciphertext BYTEA NOT NULL,
 has_2fa BOOLEAN NOT NULL DEFAULT FALSE,
 has_recovery BOOLEAN NOT NULL DEFAULT FALSE,
 version BIGINT NOT NULL DEFAULT 1,
 last_rotated_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 UNIQUE (owner_id, email)
);
ALTER TABLE gpt_managed_accounts ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;`

type gptVaultBinding struct {
	ID      int64
	Version int64
}

type gptVaultPayload struct {
	Password     string `json:"password"`
	TOTPSecret   string `json:"totp_secret,omitempty"`
	RecoveryCode string `json:"recovery_code,omitempty"`
}

func gptVaultAAD(ownerID int64, email string) []byte {
	return []byte("sakura-gpt-mfa-vault-v1\x00" + strconv.FormatInt(ownerID, 10) + "\x00" + strings.ToLower(strings.TrimSpace(email)))
}

func (s *Store) sealGPTVault(ownerID int64, email string, payload gptVaultPayload) ([]byte, []byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, s.aead.Seal(nil, nonce, raw, gptVaultAAD(ownerID, email)), nil
}

func (s *Store) openGPTVault(ownerID int64, email string, nonce, ciphertext []byte) (gptVaultPayload, error) {
	var out gptVaultPayload
	if len(nonce) != s.aead.NonceSize() {
		return out, errors.New("invalid vault nonce")
	}
	raw, err := s.aead.Open(nil, nonce, ciphertext, gptVaultAAD(ownerID, email))
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (s *Store) upsertGPTVaultAccountTx(ctx context.Context, tx pgx.Tx, ownerID int64, acc GPTAccountInput, recoveryCode string) (gptVaultBinding, error) {
	email := strings.ToLower(strings.TrimSpace(acc.Email))
	if !looksLikeEmail(email) || (acc.Password == "" && strings.TrimSpace(acc.TOTPSecret) == "") {
		return gptVaultBinding{}, errors.New("缺少有效邮箱，且密码与 2FA 密钥至少提供一项")
	}
	totpClean := ""
	if strings.TrimSpace(acc.TOTPSecret) != "" {
		norm, err := NormalizeTOTPSecret(acc.TOTPSecret)
		if err != nil {
			return gptVaultBinding{}, err
		}
		totpClean = norm
	}
	rec := strings.TrimSpace(recoveryCode)
	note := strings.TrimSpace(acc.Note)

	var existingID, existingVer int64
	var existingNote string
	var oldNonce, oldCipher []byte
	err := tx.QueryRow(ctx, `
SELECT id, note, secret_nonce, secret_ciphertext, version
FROM gpt_managed_accounts
WHERE owner_id=$1 AND email=$2
FOR UPDATE`, ownerID, email).Scan(&existingID, &existingNote, &oldNonce, &oldCipher, &existingVer)
	if err == nil {
		// Preserve omitted password / totp_secret / recovery_code / note when updating an existing vault account (P0-03).
		existingPayload, decErr := s.openGPTVault(ownerID, email, oldNonce, oldCipher)
		if decErr != nil {
			return gptVaultBinding{}, decErr
		}
		pwd := acc.Password
		if pwd == "" {
			pwd = existingPayload.Password
		}
		if totpClean == "" {
			totpClean = existingPayload.TOTPSecret
		}
		if rec == "" {
			rec = existingPayload.RecoveryCode
		}
		if note == "" {
			note = existingNote
		}
		nonce, cipher, sealErr := s.sealGPTVault(ownerID, email, gptVaultPayload{
			Password:     pwd,
			TOTPSecret:   totpClean,
			RecoveryCode: rec,
		})
		if sealErr != nil {
			return gptVaultBinding{}, sealErr
		}
		var newVer int64
		if err := tx.QueryRow(ctx, `
UPDATE gpt_managed_accounts
SET note=$2, secret_nonce=$3, secret_ciphertext=$4, has_2fa=$5, has_recovery=$6, version=version+1, updated_at=now()
WHERE id=$1 AND owner_id=$7
RETURNING version`, existingID, note, nonce, cipher, totpClean != "", rec != "", ownerID).Scan(&newVer); err != nil {
			return gptVaultBinding{}, err
		}
		return gptVaultBinding{ID: existingID, Version: newVer}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return gptVaultBinding{}, err
	}

	nonce, cipher, err := s.sealGPTVault(ownerID, email, gptVaultPayload{
		Password:     acc.Password,
		TOTPSecret:   totpClean,
		RecoveryCode: rec,
	})
	if err != nil {
		return gptVaultBinding{}, err
	}
	var id, ver int64
	err = tx.QueryRow(ctx, `
INSERT INTO gpt_managed_accounts (owner_id, email, note, secret_nonce, secret_ciphertext, has_2fa, has_recovery, version, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 1, now())
RETURNING id, version`, ownerID, email, note, nonce, cipher, totpClean != "", rec != "").Scan(&id, &ver)
	return gptVaultBinding{ID: id, Version: ver}, err
}

func (s *Store) upsertGPTVaultAccount(ctx context.Context, ownerID int64, acc GPTAccountInput, recoveryCode string) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	b, err := s.upsertGPTVaultAccountTx(ctx, tx, ownerID, acc, recoveryCode)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return b.ID, nil
}

func (s *Store) upsertGPTVaultAccountsBatch(ctx context.Context, ownerID int64, accounts []GPTAccountInput) ([]int64, map[string]gptVaultBinding, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	ids := make([]int64, 0, len(accounts))
	bindings := make(map[string]gptVaultBinding, len(accounts))
	for _, acc := range accounts {
		b, err := s.upsertGPTVaultAccountTx(ctx, tx, ownerID, acc, "")
		if err != nil {
			return nil, nil, err
		}
		ids = append(ids, b.ID)
		bindings[strings.ToLower(strings.TrimSpace(acc.Email))] = b
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	return ids, bindings, nil
}

// updateGPTVaultRotated2FAByID updates the rotated 2FA secret strictly for the original (id, owner_id, version)
// captured when the job started, preventing a stale callback from overwriting a deleted-and-recreated row (P1-04).
func (s *Store) updateGPTVaultRotated2FAByID(ctx context.Context, id, ownerID, expectedVersion int64, email, newSecret, recoveryCode string, fallbackPassword ...string) error {
	cleanEmail := strings.ToLower(strings.TrimSpace(email))
	cleanSecret, err := NormalizeTOTPSecret(newSecret)
	if err != nil || cleanSecret == "" {
		return errors.New("无效的新 2FA 密钥")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var dbEmail string
	var dbVersion int64
	var nonce, cipher []byte
	err = tx.QueryRow(ctx, `SELECT email, secret_nonce, secret_ciphertext, version FROM gpt_managed_accounts WHERE id=$1 AND owner_id=$2 FOR UPDATE`, id, ownerID).Scan(&dbEmail, &nonce, &cipher, &dbVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("原托管账号已被删除，未写入新记录，请手动核对新 2FA 密钥")
	}
	if err != nil {
		return err
	}
	if !strings.EqualFold(dbEmail, cleanEmail) || dbVersion != expectedVersion {
		return errors.New("原托管账号在换绑期间已被修改或重建，未覆盖当前记录，请手动核对新 2FA 密钥")
	}
	payload, err := s.openGPTVault(ownerID, cleanEmail, nonce, cipher)
	if err != nil {
		return err
	}
	if payload.Password == "" && len(fallbackPassword) > 0 && fallbackPassword[0] != "" {
		payload.Password = fallbackPassword[0]
	}
	payload.TOTPSecret = cleanSecret
	if strings.TrimSpace(recoveryCode) != "" {
		payload.RecoveryCode = strings.TrimSpace(recoveryCode)
	}
	newNonce, newCipher, err := s.sealGPTVault(ownerID, cleanEmail, payload)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE gpt_managed_accounts SET secret_nonce=$2, secret_ciphertext=$3, has_2fa=TRUE, has_recovery=$4, version=version+1, last_rotated_at=now(), updated_at=now() WHERE id=$1 AND owner_id=$5 AND version=$6`,
		id, newNonce, newCipher, payload.RecoveryCode != "", ownerID, expectedVersion)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("回写加密库版本冲突，未覆盖当前记录")
	}
	return tx.Commit(ctx)
}

func (s *Server) handleParseCodexAccounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Text string `json:"text"`
	}
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求 JSON 格式无效")
		return
	}
	accounts, skipped, issues := ParseGPTAccountSmart(req.Text)
	preview := make([]map[string]any, 0, len(accounts))
	for _, a := range accounts {
		preview = append(preview, map[string]any{
			"email":        a.Email,
			"has_password": a.Password != "",
			"has_2fa":      a.TOTPSecret != "",
			"totp_secret":  MaskTOTPSecret(a.TOTPSecret),
		})
	}
	writeJSON(w, 200, map[string]any{
		"accounts": preview,
		"skipped":  skipped,
		"issues":   issues,
	})
}

func (s *Server) handleListGPTVaultAccounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ownerID := currentUser(r).ID
	rows, err := s.store.pool.Query(r.Context(), `
SELECT id, email, note, secret_nonce, secret_ciphertext, has_2fa, has_recovery, last_rotated_at, updated_at
FROM gpt_managed_accounts
WHERE owner_id=$1
ORDER BY updated_at DESC, id DESC`, ownerID)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取 GPT 2FA 账号列表失败")
		return
	}
	defer rows.Close()

	now := time.Now()
	rem := 30 - (now.Unix() % 30)
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var email, note string
		var nonce, cipher []byte
		var has2FA, hasRecovery bool
		var lastRotated *time.Time
		var updatedAt time.Time
		if err := rows.Scan(&id, &email, &note, &nonce, &cipher, &has2FA, &hasRecovery, &lastRotated, &updatedAt); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "解析 GPT 2FA 账号失败")
			return
		}
		currentCode := ""
		totpSecret := ""
		hasPassword := false
		if payload, err := s.store.openGPTVault(ownerID, email, nonce, cipher); err == nil {
			hasPassword = payload.Password != ""
			if payload.TOTPSecret != "" {
				totpSecret = payload.TOTPSecret
				if code, err := totp.GenerateCode(payload.TOTPSecret, now); err == nil {
					currentCode = code
				}
			}
		}
		var rotatedStr any
		if lastRotated != nil {
			rotatedStr = lastRotated.UTC().Format(time.RFC3339)
		}
		list = append(list, map[string]any{
			"id":                id,
			"email":             email,
			"note":              note,
			"has_2fa":           has2FA,
			"has_password":      hasPassword,
			"has_recovery":      hasRecovery,
			"totp_secret":       totpSecret,
			"current_code":      currentCode,
			"remaining_seconds": rem,
			"last_rotated_at":   rotatedStr,
			"updated_at":        updatedAt.UTC().Format(time.RFC3339),
		})
	}
	if err := rows.Err(); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号列表中断")
		return
	}
	writeJSON(w, 200, map[string]any{
		"data":              list,
		"remaining_seconds": rem,
	})
}

func (s *Server) handleUpsertGPTVaultAccounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Accounts []GPTAccountInput `json:"accounts"`
		RawText  string            `json:"raw_text"`
	}
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求 JSON 格式无效")
		return
	}

	var parsed []GPTAccountInput
	skipped := 0
	var issues []string
	seen := make(map[string]bool)
	addUnique := func(in GPTAccountInput) {
		in.Email = strings.TrimSpace(in.Email)
		in.TOTPSecret = strings.TrimSpace(in.TOTPSecret)
		in.Note = strings.TrimSpace(in.Note)
		if !looksLikeEmail(in.Email) || (in.Password == "" && in.TOTPSecret == "") {
			return
		}
		if in.TOTPSecret != "" {
			norm, err := NormalizeTOTPSecret(in.TOTPSecret)
			if err != nil {
				issues = append(issues, in.Email+": "+err.Error())
				return
			}
			in.TOTPSecret = norm
		}
		key := strings.ToLower(in.Email)
		if seen[key] {
			skipped++
			return
		}
		seen[key] = true
		parsed = append(parsed, in)
	}

	for _, a := range req.Accounts {
		addUnique(a)
	}
	if strings.TrimSpace(req.RawText) != "" {
		smart, sk, iss := ParseGPTAccountSmart(req.RawText)
		skipped += sk
		issues = append(issues, iss...)
		for _, a := range smart {
			addUnique(a)
		}
	}
	if len(issues) > 0 {
		writeAPIError(w, 400, "invalid_request_error", "invalid_input", strings.Join(issues, "；"))
		return
	}
	if len(parsed) == 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "未识别到有效的 GPT 邮箱与密码")
		return
	}
	if len(parsed) > 200 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "单次最多保存 200 个账号")
		return
	}

	ownerID := currentUser(r).ID
	ids, _, err := s.store.upsertGPTVaultAccountsBatch(r.Context(), ownerID, parsed)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存账号到 2FA 管理库失败")
		return
	}

	writeJSON(w, 200, map[string]any{
		"saved":   len(ids),
		"skipped": skipped,
		"ids":     ids,
	})
}

func (s *Server) handleGetGPTVaultSecret(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	ownerID := currentUser(r).ID
	var email string
	var nonce, cipher []byte
	err = s.store.pool.QueryRow(r.Context(), `SELECT email, secret_nonce, secret_ciphertext FROM gpt_managed_accounts WHERE id=$1 AND owner_id=$2`, id, ownerID).Scan(&email, &nonce, &cipher)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号失败")
		return
	}
	payload, err := s.store.openGPTVault(ownerID, email, nonce, cipher)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "解密 2FA 密钥失败")
		return
	}
	now := time.Now()
	resp := map[string]any{
		"id":                id,
		"email":             email,
		"totp_secret":       payload.TOTPSecret,
		"recovery_code":     payload.RecoveryCode,
		"remaining_seconds": 30 - (now.Unix() % 30),
	}
	if payload.TOTPSecret != "" {
		if code, err := totp.GenerateCode(payload.TOTPSecret, now); err == nil {
			resp["code"] = code
		}
		if uri, qr, err := RenderTOTPQRDataURL(email, payload.TOTPSecret); err == nil {
			resp["otpauth_uri"] = uri
			resp["qr_data_url"] = qr
		}
	}
	writeJSON(w, 200, resp)
}

func (s *Server) handleDeleteGPTVaultAccount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	tag, err := s.store.pool.Exec(r.Context(), `DELETE FROM gpt_managed_accounts WHERE id=$1 AND owner_id=$2`, id, currentUser(r).ID)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "删除账号失败")
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	writeJSON(w, 200, map[string]bool{"deleted": true})
}

func (s *Server) handleRotateGPTVaultAccount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	var req struct {
		Password         string `json:"password"`
		AlsoExtract      bool   `json:"also_extract"`
		IncludeSensitive bool   `json:"include_sensitive"`
		Headless         bool   `json:"headless"`
		ProxyID          int64  `json:"proxy_id"`
		Proxy            string `json:"proxy"`
		PoolGroupID      int64  `json:"pool_group_id"`
		AutoAddToGateway bool   `json:"auto_add_to_gateway"`
	}
	if err := decodeJSON(r, 4096, &req); err != nil && err.Error() != "EOF" {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数无效")
		return
	}
	proxy, err := s.resolveCodexProxy(r.Context(), req.ProxyID, req.Proxy)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_proxy", err.Error())
		return
	}
	if req.PoolGroupID > 0 {
		var provider string
		err := s.store.pool.QueryRow(r.Context(), `SELECT subscription_provider FROM groups WHERE id=$1 AND subscription_provider IS NOT NULL`, req.PoolGroupID).Scan(&provider)
		if errors.Is(err, pgx.ErrNoRows) || provider != codexProtocol {
			writeAPIError(w, 400, "invalid_request_error", "invalid_pool", "目标分组必须是 ChatGPT / Codex 订阅分组")
			return
		}
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "无法验证目标分组")
			return
		}
	}

	ownerID := currentUser(r).ID
	var email, note string
	var nonce, cipher []byte
	var expectedVersion int64
	err = s.store.pool.QueryRow(r.Context(), `SELECT email, note, secret_nonce, secret_ciphertext, version FROM gpt_managed_accounts WHERE id=$1 AND owner_id=$2`, id, ownerID).Scan(&email, &note, &nonce, &cipher, &expectedVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号失败")
		return
	}
	payload, err := s.store.openGPTVault(ownerID, email, nonce, cipher)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "解密账号凭据失败")
		return
	}
	loginPassword := payload.Password
	if loginPassword == "" {
		loginPassword = req.Password
	}
	if loginPassword == "" {
		writeAPIError(w, 400, "invalid_request_error", "missing_password", "该 2FA 条目未保存 GPT 登录密码，请先填写密码后再更换 2FA")
		return
	}

	mode := codexModeRotate2FA
	if req.AlsoExtract {
		mode = codexModeRotateAndExtract
	}
	jobReq := codexJobRequest{
		Mode:             mode,
		Proxy:            proxy,
		Headless:         req.Headless,
		IncludeSensitive: req.IncludeSensitive,
		PoolGroupID:      req.PoolGroupID,
		AutoAddToGateway: req.AutoAddToGateway,
	}
	job, err := s.codexJobs.startJobWithHook(s, ownerID, jobReq, []GPTAccountInput{{
		Email:      email,
		Password:   loginPassword,
		TOTPSecret: payload.TOTPSecret,
		Note:       note,
	}}, func(accEmail, newSecret, recoveryCode string) (bool, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.store.updateGPTVaultRotated2FAByID(ctx, id, ownerID, expectedVersion, accEmail, newSecret, recoveryCode, loginPassword); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		writeAPIError(w, 429, "server_error", "job_limit", err.Error())
		return
	}
	writeJSON(w, 201, job.snapshot(true))
}

func (s *Server) handleExtractGPTVaultAccount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	var req struct {
		IncludeSensitive bool   `json:"include_sensitive"`
		Headless         bool   `json:"headless"`
		KeepSession      bool   `json:"keep_session"`
		ProxyID          int64  `json:"proxy_id"`
		Proxy            string `json:"proxy"`
		PoolGroupID      int64  `json:"pool_group_id"`
		AutoAddToGateway bool   `json:"auto_add_to_gateway"`
	}
	if err := decodeJSON(r, 4096, &req); err != nil && err.Error() != "EOF" {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数无效")
		return
	}
	proxy, err := s.resolveCodexProxy(r.Context(), req.ProxyID, req.Proxy)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_proxy", err.Error())
		return
	}
	if req.PoolGroupID > 0 {
		var provider string
		err := s.store.pool.QueryRow(r.Context(), `SELECT subscription_provider FROM groups WHERE id=$1 AND subscription_provider IS NOT NULL`, req.PoolGroupID).Scan(&provider)
		if errors.Is(err, pgx.ErrNoRows) || provider != codexProtocol {
			writeAPIError(w, 400, "invalid_request_error", "invalid_pool", "目标分组必须是 ChatGPT / Codex 订阅分组")
			return
		}
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "无法验证目标分组")
			return
		}
	}

	ownerID := currentUser(r).ID
	var email, note string
	var nonce, cipher []byte
	var expectedVersion int64
	err = s.store.pool.QueryRow(r.Context(), `SELECT email, note, secret_nonce, secret_ciphertext, version FROM gpt_managed_accounts WHERE id=$1 AND owner_id=$2`, id, ownerID).Scan(&email, &note, &nonce, &cipher, &expectedVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号失败")
		return
	}
	payload, err := s.store.openGPTVault(ownerID, email, nonce, cipher)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "解密账号凭据失败")
		return
	}

	jobReq := codexJobRequest{
		Mode:             codexModeExtract,
		Proxy:            proxy,
		Headless:         req.Headless,
		IncludeSensitive: req.IncludeSensitive,
		KeepSession:      req.KeepSession,
		PoolGroupID:      req.PoolGroupID,
		AutoAddToGateway: req.AutoAddToGateway,
	}
	job, err := s.codexJobs.startJobWithHook(s, ownerID, jobReq, []GPTAccountInput{{
		Email:      email,
		Password:   payload.Password,
		TOTPSecret: payload.TOTPSecret,
		Note:       note,
	}}, func(accEmail, newSecret, recoveryCode string) (bool, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.store.updateGPTVaultRotated2FAByID(ctx, id, ownerID, expectedVersion, accEmail, newSecret, recoveryCode); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		writeAPIError(w, 429, "server_error", "job_limit", err.Error())
		return
	}
	writeJSON(w, 201, job.snapshot(true))
}
