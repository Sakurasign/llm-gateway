package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"
)

type codexAutomationEndpoints struct {
	AuthorizeURL       string
	TokenURL           string
	ChatGPTLoginURL    string
	ChatGPTSecurityURL string
	CallbackPort       int // 1455 by default; 0 picks an ephemeral port in tests
}

func defaultCodexAutomationEndpoints() codexAutomationEndpoints {
	return codexAutomationEndpoints{
		AuthorizeURL:       codexAuthorizeURL,
		TokenURL:           codexTokenURL,
		ChatGPTLoginURL:    "https://chatgpt.com/auth/login",
		ChatGPTSecurityURL: "https://chatgpt.com/#settings/Security",
		CallbackPort:       1455,
	}
}

func normalizeOriginKey(rawURL string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + host + ":" + port, true
}

func (ep codexAutomationEndpoints) allowedOrigins() map[string]bool {
	origins := make(map[string]bool)
	isOfficial := false
	for _, raw := range []string{ep.AuthorizeURL, ep.ChatGPTLoginURL, ep.ChatGPTSecurityURL} {
		if key, ok := normalizeOriginKey(raw); ok {
			origins[key] = true
			if key == "https://auth.openai.com:443" || key == "https://chatgpt.com:443" {
				isOfficial = true
			}
		}
	}
	if isOfficial {
		origins["https://auth.openai.com:443"] = true
		origins["https://auth0.openai.com:443"] = true
		origins["https://chatgpt.com:443"] = true
		origins["https://chat.openai.com:443"] = true
	}
	return origins
}

func isTrustedAutomationURL(rawURL string, ep codexAutomationEndpoints) bool {
	key, ok := normalizeOriginKey(rawURL)
	if !ok {
		return false
	}
	allowed := ep.allowedOrigins()
	if allowed[key] {
		return true
	}
	if allowed["https://auth.openai.com:443"] || allowed["https://chatgpt.com:443"] {
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err == nil && strings.EqualFold(u.Scheme, "https") && (u.Port() == "" || u.Port() == "443") {
			host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			if host == "openai.com" || strings.HasSuffix(host, ".openai.com") ||
				host == "chatgpt.com" || strings.HasSuffix(host, ".chatgpt.com") {
				return true
			}
		}
	}
	return false
}

func sanitizeUpstreamMessage(raw string, redact ...string) string {
	s := raw
	for _, secret := range redact {
		if len(secret) >= 4 {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
		}
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	for _, secret := range redact {
		if len(secret) < 4 {
			continue
		}
		norm := strings.Join(strings.Fields(secret), " ")
		if norm != "" {
			s = strings.ReplaceAll(s, norm, "[REDACTED]")
		}
	}
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

type codexJobMode string

const (
	codexModeExtract          codexJobMode = "extract"
	codexModeRotate2FA        codexJobMode = "rotate_2fa"
	codexModeRotateAndExtract codexJobMode = "rotate_and_extract"
)

// codexJobRequest intentionally omits any executable/browser path field so HTTP callers
// can never influence which binary the server launches (P0-03).
type codexJobRequest struct {
	Mode             codexJobMode      `json:"mode"`
	Accounts         []GPTAccountInput `json:"accounts"`
	BatchText        string            `json:"batch_text"`
	ProxyID          int64             `json:"proxy_id"`
	Proxy            string            `json:"proxy"`
	Headless         bool              `json:"headless"`
	IncludeSensitive bool              `json:"include_sensitive"`
	KeepSession      bool              `json:"keep_session"`
	SaveToVault      bool              `json:"save_to_vault"`
	AutoAddToGateway bool              `json:"auto_add_to_gateway"`
	PoolGroupID      int64             `json:"pool_group_id"`
	TimeoutSeconds   int               `json:"timeout_seconds"`
}

type codexAccountResult struct {
	Email          string                 `json:"email"`
	Status         string                 `json:"status"` // pending, running, waiting_human, waiting_email_code, success, failed, cancelled
	Step           string                 `json:"step"`
	Progress       int                    `json:"progress"`
	Message        string                 `json:"message,omitempty"`
	AccountID      string                 `json:"chatgpt_account_id,omitempty"`
	UserID         string                 `json:"chatgpt_user_id,omitempty"`
	PlanType       string                 `json:"plan_type,omitempty"`
	ExpiresAt      int64                  `json:"expires_at,omitempty"`
	ImportedToPool bool                   `json:"imported_to_pool,omitempty"`
	RefreshToken   string                 `json:"refresh_token,omitempty"`
	CPAFilename    string                 `json:"cpa_filename,omitempty"`
	CPAJSON        string                 `json:"cpa_json,omitempty"`
	NewTOTPSecret    string                 `json:"new_totp_secret,omitempty"`
	NewTOTPCode      string                 `json:"new_totp_code,omitempty"`
	NewTOTPRemaining int64                  `json:"new_totp_remaining,omitempty"`
	OTPAuthURI       string                 `json:"otpauth_uri,omitempty"`
	QRDataURL        string                 `json:"qr_data_url,omitempty"`
	RecoveryCode   string                 `json:"recovery_code,omitempty"`
	VaultSaved     *bool                  `json:"vault_saved,omitempty"`
	VaultError     string                 `json:"vault_error,omitempty"`
	Extracted      *CodexExtractedAccount `json:"-"`
}

type codexLogEntry struct {
	At      string `json:"at"`
	Account string `json:"account,omitempty"`
	Message string `json:"message"`
}

type codexJob struct {
	mu               sync.Mutex
	ID               string
	OwnerID          int64
	Mode             codexJobMode
	Status           string // running, waiting_human, waiting_email_code, completed, failed, cancelled
	Prompt           string
	CreatedAt        time.Time
	UpdatedAt        time.Time
	IncludeSensitive bool
	PoolGroupID      int64
	Results          []codexAccountResult
	Logs             []codexLogEntry
	cancel           context.CancelFunc
	deleted          bool
	expiryTimer      *time.Timer

	// Interactive email OTP state (guarded by mu).
	awaitingInput bool
	inputCh       chan string

	// Cross-stage TOTP anti-replay tracker: normalized Base32 secret -> last used 30s time step (P1-01).
	usedTOTPSteps map[string]int64

	// Currently running CDP session (exposed strictly during waiting_human for manual user interaction).
	activeSess *cdpSession

	// Optional live authenticated CDP session retained briefly after single-account extraction.
	liveSess    *cdpSession
	liveAcc     GPTAccountInput
	liveReq     codexJobRequest
	liveIdx     int
	liveExpires time.Time
	liveTimer   *time.Timer
	rotating    bool

	// Optional hook invoked ONLY after P0-02 post-recheck confirms new 2FA is active.
	// Returns (persistedToVault, error). Persistence errors MUST surface explicitly (never swallowed).
	on2FARotated func(email, newSecret, recoveryCode string) (bool, error)
}

type codexJobSnapshot struct {
	ID               string               `json:"id"`
	Mode             codexJobMode         `json:"mode"`
	Status           string               `json:"status"`
	Progress         int                  `json:"progress"`
	Prompt           string               `json:"prompt,omitempty"`
	CreatedAt        string               `json:"created_at"`
	UpdatedAt        string               `json:"updated_at"`
	Total            int                  `json:"total"`
	Succeeded        int                  `json:"succeeded"`
	Failed           int                  `json:"failed"`
	Results          []codexAccountResult `json:"results"`
	Logs             []codexLogEntry      `json:"logs"`
	Sub2APIJSON      string               `json:"sub2api_json,omitempty"`
	CockpitJSON      string               `json:"cockpit_json,omitempty"`
	AuthJSON         string               `json:"auth_json,omitempty"`
	CPAJSON          string               `json:"cpa_json,omitempty"`
	ExtractedCount   int                  `json:"extracted_count"`
	HasActiveSession bool                 `json:"has_active_session"`
	HasLiveSession   bool                 `json:"has_live_session"`
}

type codexAutomationManager struct {
	mu        sync.Mutex
	jobs      map[string]*codexJob
	endpoints codexAutomationEndpoints
}

func (m *codexAutomationManager) getEndpoints() codexAutomationEndpoints {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.endpoints.AuthorizeURL == "" {
		return defaultCodexAutomationEndpoints()
	}
	return m.endpoints
}

func (m *codexAutomationManager) setEndpoints(ep codexAutomationEndpoints) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.endpoints = ep
}

func (j *codexJob) cancelCurrent() {
	j.mu.Lock()
	cancel := j.cancel
	j.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (j *codexJob) setCancel(fn context.CancelFunc) {
	j.mu.Lock()
	j.cancel = fn
	j.mu.Unlock()
}

func (j *codexJob) setActiveSession(sess *cdpSession) {
	j.mu.Lock()
	j.activeSess = sess
	j.mu.Unlock()
}

func (j *codexJob) clearActiveSession(sess *cdpSession) {
	j.mu.Lock()
	if j.activeSess == sess {
		j.activeSess = nil
	}
	j.mu.Unlock()
}

func (j *codexJob) remoteSession() (*cdpSession, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.deleted || j.activeSess == nil {
		return nil, false
	}
	if j.Status != "running" && j.Status != "waiting_human" && j.Status != "waiting_email_code" {
		return nil, false
	}
	return j.activeSess, true
}

func (j *codexJob) closeLiveSession() {
	j.mu.Lock()
	sess := j.liveSess
	timer := j.liveTimer
	j.liveSess = nil
	j.liveTimer = nil
	j.liveExpires = time.Time{}
	// Release raw credentials and request references immediately (P1-03).
	j.liveAcc = GPTAccountInput{}
	j.liveReq = codexJobRequest{}
	j.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	if sess != nil {
		sess.Close()
	}
}

func totpStepHashKey(cleanSecret string) string {
	sum := sha256.Sum256([]byte("sakura-totp-step:" + cleanSecret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (j *codexJob) nextTOTPCode(ctx context.Context, rawSecret string) (string, error) {
	clean, err := NormalizeTOTPSecret(rawSecret)
	if err != nil || clean == "" {
		return "", errors.New("缺少有效的 2FA 密钥")
	}
	// Store only a one-way SHA-256 hash in usedTOTPSteps so raw Base32 secrets are never retained (P1-03).
	key := totpStepHashKey(clean)
	j.mu.Lock()
	if j.usedTOTPSteps == nil {
		j.usedTOTPSteps = make(map[string]int64)
	}
	lastStep, ok := j.usedTOTPSteps[key]
	if !ok {
		lastStep = -1
	}
	j.mu.Unlock()

	code, step, err := GenerateTOTPWithWait(ctx, clean, lastStep)
	if err != nil {
		return "", err
	}
	j.mu.Lock()
	if !j.deleted {
		if j.usedTOTPSteps == nil {
			j.usedTOTPSteps = make(map[string]int64)
		}
		if prev, exists := j.usedTOTPSteps[key]; !exists || step > prev {
			j.usedTOTPSteps[key] = step
		}
	}
	j.mu.Unlock()
	return code, nil
}

func (j *codexJob) drainInput() {
	for {
		select {
		case <-j.inputCh:
		default:
			return
		}
	}
}

func (j *codexJob) setAwaitingInput(v bool) {
	j.mu.Lock()
	j.awaitingInput = v
	j.mu.Unlock()
}

func (j *codexJob) scheduleAutoPurge(m *codexAutomationManager) {
	j.mu.Lock()
	if j.deleted {
		j.mu.Unlock()
		return
	}
	if j.expiryTimer != nil {
		j.expiryTimer.Stop()
	}
	id := j.ID
	j.expiryTimer = time.AfterFunc(30*time.Minute, func() {
		m.deleteJobInternal(id)
	})
	j.mu.Unlock()
}

func (m *codexAutomationManager) pruneLocked() {
	cutoff := time.Now().Add(-30 * time.Minute)
	for id, job := range m.jobs {
		job.mu.Lock()
		stale := (job.Status == "completed" || job.Status == "failed" || job.Status == "cancelled") && job.UpdatedAt.Before(cutoff)
		job.mu.Unlock()
		if stale {
			job.closeLiveSession()
			delete(m.jobs, id)
		}
	}
}

var errCodexJobLimit = errors.New("任务数量已达上限，请先清除旧任务")

func (m *codexAutomationManager) startJob(s *Server, ownerID int64, req codexJobRequest, accounts []GPTAccountInput) (*codexJob, error) {
	return m.startJobWithHooks(s, ownerID, req, accounts, nil, nil)
}

func (m *codexAutomationManager) startJobWithHook(s *Server, ownerID int64, req codexJobRequest, accounts []GPTAccountInput, on2FARotated func(email, newSecret, recoveryCode string) (bool, error)) (*codexJob, error) {
	return m.startJobWithHooks(s, ownerID, req, accounts, nil, on2FARotated)
}

// startJobWithHooks verifies job admission capacity BEFORE executing beforeLaunch (e.g. vault persistence)
// so a rejected HTTP 429 request never mutates persistent state, and rolls back slot reservation on beforeLaunch error.
func (m *codexAutomationManager) startJobWithHooks(
	s *Server,
	ownerID int64,
	req codexJobRequest,
	accounts []GPTAccountInput,
	beforeLaunch func() error,
	on2FARotated func(email, newSecret, recoveryCode string) (bool, error),
) (*codexJob, error) {
	id, err := randomHex(12)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if timeout < 30*time.Second || timeout > 30*time.Minute {
		timeout = 4 * time.Minute
	}
	totalTimeout := timeout * time.Duration(min(len(accounts), 10))
	if totalTimeout > 45*time.Minute {
		totalTimeout = 45 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), totalTimeout)

	results := make([]codexAccountResult, len(accounts))
	for i, acc := range accounts {
		results[i] = codexAccountResult{
			Email:  acc.Email,
			Status: "pending",
			Step:   "排队等待",
		}
	}
	now := time.Now()
	job := &codexJob{
		ID:               id,
		OwnerID:          ownerID,
		Mode:             req.Mode,
		Status:           "running",
		CreatedAt:        now,
		UpdatedAt:        now,
		IncludeSensitive: req.IncludeSensitive,
		PoolGroupID:      req.PoolGroupID,
		Results:          results,
		Logs:             make([]codexLogEntry, 0, 32),
		cancel:           cancel,
		inputCh:          make(chan string, 1),
		usedTOTPSteps:    make(map[string]int64),
		on2FARotated:     on2FARotated,
	}

	m.mu.Lock()
	if m.jobs == nil {
		m.jobs = make(map[string]*codexJob)
	}
	m.pruneLocked()
	if len(m.jobs) >= 64 {
		m.mu.Unlock()
		cancel()
		return nil, errCodexJobLimit
	}
	m.jobs[id] = job
	m.mu.Unlock()

	if beforeLaunch != nil {
		if err := beforeLaunch(); err != nil {
			m.deleteJobInternal(id)
			return nil, err
		}
	}

	// Strip raw accounts/batch text from req copy before handing to goroutine (P1-03).
	cleanReq := req
	cleanReq.Accounts = nil
	cleanReq.BatchText = ""

	go m.executeJob(ctx, cancel, s, job, cleanReq, accounts, timeout)
	return job, nil
}

// getJobForOwner enforces strict owner isolation so admins cannot read/mutate other admins' jobs (P0-01).
func (m *codexAutomationManager) getJobForOwner(id string, ownerID int64) (*codexJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked()
	job, ok := m.jobs[id]
	if !ok || job.OwnerID != ownerID {
		return nil, false
	}
	return job, true
}

func (m *codexAutomationManager) listSnapshots(ownerID int64) []codexJobSnapshot {
	m.mu.Lock()
	m.pruneLocked()
	jobs := make([]*codexJob, 0, len(m.jobs))
	for _, j := range m.jobs {
		if j.OwnerID == ownerID {
			jobs = append(jobs, j)
		}
	}
	m.mu.Unlock()

	for i := 0; i < len(jobs); i++ {
		for k := i + 1; k < len(jobs); k++ {
			if jobs[k].CreatedAt.After(jobs[i].CreatedAt) {
				jobs[i], jobs[k] = jobs[k], jobs[i]
			}
		}
	}
	out := make([]codexJobSnapshot, 0, len(jobs))
	for _, j := range jobs {
		out = append(out, j.snapshot(false))
	}
	return out
}

func (m *codexAutomationManager) deleteJobForOwner(id string, ownerID int64) bool {
	m.mu.Lock()
	job, ok := m.jobs[id]
	if !ok || job.OwnerID != ownerID {
		m.mu.Unlock()
		return false
	}
	delete(m.jobs, id)
	m.mu.Unlock()
	m.finalizeDeletedJob(job)
	return true
}

func (m *codexAutomationManager) deleteJobInternal(id string) {
	m.mu.Lock()
	job, ok := m.jobs[id]
	if ok {
		delete(m.jobs, id)
	}
	m.mu.Unlock()
	if ok {
		m.finalizeDeletedJob(job)
	}
}

func (m *codexAutomationManager) finalizeDeletedJob(job *codexJob) {
	job.mu.Lock()
	job.deleted = true
	job.awaitingInput = false
	cancel := job.cancel
	expTimer := job.expiryTimer
	job.expiryTimer = nil
	// Clear all sensitive fields and anti-replay map in memory (P1-03).
	job.usedTOTPSteps = nil
	for i := range job.Results {
		job.Results[i].RefreshToken = ""
		job.Results[i].CPAJSON = ""
		job.Results[i].NewTOTPSecret = ""
		job.Results[i].NewTOTPCode = ""
		job.Results[i].NewTOTPRemaining = 0
		job.Results[i].OTPAuthURI = ""
		job.Results[i].QRDataURL = ""
		job.Results[i].RecoveryCode = ""
		job.Results[i].Extracted = nil
	}
	job.mu.Unlock()
	if expTimer != nil {
		expTimer.Stop()
	}
	if cancel != nil {
		cancel()
	}
	job.closeLiveSession()
}

func (j *codexJob) addLog(account, message string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.UpdatedAt = time.Now()
	if len(j.Logs) >= 300 {
		j.Logs = append(j.Logs[1:], codexLogEntry{
			At:      time.Now().Format("15:04:05"),
			Account: account,
			Message: message,
		})
		return
	}
	j.Logs = append(j.Logs, codexLogEntry{
		At:      time.Now().Format("15:04:05"),
		Account: account,
		Message: message,
	})
}

func (j *codexJob) setAccountProgress(idx int, progress int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if idx >= 0 && idx < len(j.Results) {
		if progress > j.Results[idx].Progress || progress == 100 {
			j.Results[idx].Progress = progress
		}
		j.UpdatedAt = time.Now()
	}
}

func (j *codexJob) setAccountState(idx int, status, step, message, jobStatus, prompt string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.UpdatedAt = time.Now()
	if idx >= 0 && idx < len(j.Results) {
		j.Results[idx].Status = status
		j.Results[idx].Step = step
		j.Results[idx].Message = message
	}
	if jobStatus != "" {
		j.Status = jobStatus
	}
	j.Prompt = prompt
}

// submitInteractiveInput only accepts input when the job is actively awaiting an email code (P1-07).
func (j *codexJob) submitInteractiveInput(code string) bool {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return false
	}
	j.mu.Lock()
	active := !j.deleted && j.Status == "waiting_email_code" && j.awaitingInput
	if !active {
		j.mu.Unlock()
		return false
	}
	select {
	case j.inputCh <- trimmed:
		j.awaitingInput = false
		j.mu.Unlock()
		return true
	default:
		j.mu.Unlock()
		return false
	}
}

func (j *codexJob) snapshot(includeSecrets bool) codexJobSnapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	results := make([]codexAccountResult, len(j.Results))
	copy(results, j.Results)
	if !includeSecrets {
		// Summary list DTO must never expose 2FA secrets, QR data, recovery codes, or tokens (P0-01).
		for i := range results {
			results[i].RefreshToken = ""
			results[i].CPAJSON = ""
			results[i].NewTOTPSecret = ""
			results[i].NewTOTPCode = ""
			results[i].NewTOTPRemaining = 0
			results[i].OTPAuthURI = ""
			results[i].QRDataURL = ""
			results[i].RecoveryCode = ""
			results[i].Extracted = nil
		}
	} else {
		now := time.Now()
		rem := 30 - (now.Unix() % 30)
		for i := range results {
			if results[i].NewTOTPSecret != "" {
				if code, err := totp.GenerateCode(results[i].NewTOTPSecret, now); err == nil {
					results[i].NewTOTPCode = code
					results[i].NewTOTPRemaining = rem
				}
			}
		}
	}
	logs := make([]codexLogEntry, len(j.Logs))
	copy(logs, j.Logs)

	var extracted []CodexExtractedAccount
	succeeded, failed := 0, 0
	totalProgress := 0
	for i, r := range j.Results {
		switch r.Status {
		case "success":
			succeeded++
			totalProgress += 100
			results[i].Progress = 100
		case "failed", "cancelled":
			if r.Status == "failed" {
				failed++
			}
			totalProgress += 100
		default:
			totalProgress += r.Progress
		}
		if r.Extracted != nil {
			extracted = append(extracted, *r.Extracted)
		}
	}
	overallProgress := 0
	if len(j.Results) > 0 {
		overallProgress = totalProgress / len(j.Results)
	}
	if j.Status == "completed" {
		overallProgress = 100
	}

	snap := codexJobSnapshot{
		ID:               j.ID,
		Mode:             j.Mode,
		Status:           j.Status,
		Progress:         overallProgress,
		Prompt:           j.Prompt,
		CreatedAt:        j.CreatedAt.Format(time.RFC3339),
		UpdatedAt:        j.UpdatedAt.Format(time.RFC3339),
		Total:            len(j.Results),
		Succeeded:        succeeded,
		Failed:           failed,
		Results:          results,
		Logs:             logs,
		ExtractedCount:   len(extracted),
		HasActiveSession: !j.deleted && j.activeSess != nil && (j.Status == "running" || j.Status == "waiting_human" || j.Status == "waiting_email_code"),
		HasLiveSession:   j.liveSess != nil && !j.rotating && !j.deleted && time.Now().Before(j.liveExpires),
	}

	if includeSecrets && len(extracted) > 0 {
		if b, err := json.MarshalIndent(BuildSub2APIExport(extracted), "", "  "); err == nil {
			snap.Sub2APIJSON = string(b)
		}
		if b, err := json.MarshalIndent(BuildCockpitToolsExport(extracted, j.IncludeSensitive), "", "  "); err == nil {
			snap.CockpitJSON = string(b)
		}
		if len(extracted) == 1 {
			if b, err := json.MarshalIndent(BuildOfficialAuthJSON(extracted[0]), "", "  "); err == nil {
				snap.AuthJSON = string(b)
			}
			if b, err := json.MarshalIndent(BuildCPAExport(extracted[0]), "", "  "); err == nil {
				snap.CPAJSON = string(b)
			}
		} else {
			cpaList := make([]map[string]any, 0, len(extracted))
			for _, ex := range extracted {
				cpaList = append(cpaList, BuildCPAExport(ex))
			}
			if b, err := json.MarshalIndent(cpaList, "", "  "); err == nil {
				snap.CPAJSON = string(b)
			}
		}
	}
	return snap
}

func (m *codexAutomationManager) executeJob(ctx context.Context, ownCancel context.CancelFunc, s *Server, job *codexJob, req codexJobRequest, accounts []GPTAccountInput, perAccountTimeout time.Duration) {
	defer func() {
		// Cancel ONLY this execution's own context, never a newer live-session rotation context (P1-02).
		ownCancel()
		job.setAwaitingInput(false)
		job.scheduleAutoPurge(m)
	}()
	ep := m.getEndpoints()

	for i, acc := range accounts {
		job.drainInput()
		job.setAwaitingInput(false)
		if ctx.Err() != nil {
			job.setAccountState(i, "cancelled", "已取消", "任务被取消", "", "")
			continue
		}
		job.addLog(acc.Email, fmt.Sprintf("开始处理账号 (%d/%d)", i+1, len(accounts)))
		job.setAccountState(i, "running", "启动浏览器", "", "running", "")

		accCtx, accCancel := context.WithTimeout(ctx, perAccountTimeout)
		var err error
		switch req.Mode {
		case codexModeExtract:
			err = m.runExtractSingle(accCtx, s, ep, job, i, acc, req)
		case codexModeRotate2FA:
			err = m.runRotate2FASingle(accCtx, s, ep, job, i, acc, req, false)
		case codexModeRotateAndExtract:
			err = m.runRotate2FASingle(accCtx, s, ep, job, i, acc, req, true)
		default:
			err = errors.New("不支持的任务模式")
		}
		accCancel()

		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() == context.Canceled {
				job.setAccountState(i, "cancelled", "已取消", "任务被取消", "", "")
				job.addLog(acc.Email, "任务已取消")
			} else {
				job.setAccountState(i, "failed", "执行失败", err.Error(), "running", "")
				job.addLog(acc.Email, "失败: "+err.Error())
			}
		}
	}

	job.mu.Lock()
	job.awaitingInput = false
	if ctx.Err() == context.Canceled {
		job.Status = "cancelled"
	} else {
		anySuccess := false
		anyVaultWriteFail := false
		for _, r := range job.Results {
			if r.Status == "success" {
				anySuccess = true
			}
			if r.VaultSaved != nil && !*r.VaultSaved {
				anyVaultWriteFail = true
			}
		}
		// Never report overall "completed" if any account suffered a vault persistence failure (P1-08).
		if anySuccess && !anyVaultWriteFail {
			job.Status = "completed"
		} else {
			job.Status = "failed"
		}
	}
	job.Prompt = ""
	job.UpdatedAt = time.Now()
	job.mu.Unlock()
}

type localCallbackListener struct {
	server   *http.Server
	port     int
	callback chan string
}

func startLocalCallbackListener(port int) (*localCallbackListener, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	cbCh := make(chan string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		full := fmt.Sprintf("http://localhost:%d%s", actualPort, r.URL.RequestURI())
		select {
		case cbCh <- full:
		default:
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html><body style="font-family:sans-serif;padding:24px"><h2>Sakura Gateway: 授权回调已捕获</h2><p>可以关闭此页面，系统正在自动完成配置生成。</p></body></html>`)
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	return &localCallbackListener{server: srv, port: actualPort, callback: cbCh}, nil
}

func (l *localCallbackListener) Close() {
	if l == nil || l.server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = l.server.Shutdown(ctx)
}

func (m *codexAutomationManager) runExtractSingle(
	ctx context.Context,
	s *Server,
	ep codexAutomationEndpoints,
	job *codexJob,
	idx int,
	acc GPTAccountInput,
	req codexJobRequest,
) error {
	sess, err := launchCDPSession(ctx, cdpLaunchOptions{
		Proxy:         req.Proxy,
		Headless:      req.Headless,
		CallbackMatch: "/auth/callback",
	})
	if err != nil {
		return err
	}
	job.setActiveSession(sess)
	keepOpen := false
	defer func() {
		job.clearActiveSession(sess)
		if !keepOpen {
			sess.Close()
		}
	}()
	job.addLog(acc.Email, "独立浏览器会话已启动")
	if err := m.performOAuthInSession(ctx, s, ep, sess, job, idx, acc, req, false); err != nil {
		return err
	}
	if req.KeepSession && len(job.Results) == 1 {
		ttl := 5 * time.Minute
		job.mu.Lock()
		if !job.deleted && ctx.Err() == nil {
			keepOpen = true
			// Retain only minimal metadata needed for live-session 2FA rotation (no password stored!).
			job.liveSess = sess
			job.liveAcc = GPTAccountInput{
				Email:      acc.Email,
				TOTPSecret: acc.TOTPSecret,
			}
			job.liveReq = codexJobRequest{
				IncludeSensitive: req.IncludeSensitive,
				Proxy:            req.Proxy,
				Headless:         req.Headless,
				PoolGroupID:      req.PoolGroupID,
			}
			job.liveIdx = idx
			job.liveExpires = time.Now().Add(ttl)
			job.liveTimer = time.AfterFunc(ttl, func() {
				job.closeLiveSession()
			})
		}
		job.mu.Unlock()
		if keepOpen {
			job.addLog(acc.Email, "已保留当前登录会话 5 分钟，可直接点击「同会话换绑 2FA」免重复登录")
		}
	}
	return nil
}

// rotateInLiveSession reuses the already-authenticated CDP session from a completed extraction job
// to rotate GPT 2FA directly inside the gateway without performing a second login flow.
func (m *codexAutomationManager) rotateInLiveSession(s *Server, job *codexJob) error {
	job.mu.Lock()
	if job.deleted {
		job.mu.Unlock()
		return errors.New("任务已清除")
	}
	if job.rotating {
		job.mu.Unlock()
		return errors.New("该任务正在执行 2FA 换绑")
	}
	sess := job.liveSess
	if sess == nil || !time.Now().Before(job.liveExpires) {
		job.mu.Unlock()
		job.closeLiveSession()
		return errors.New("登录会话已关闭或过期，请在提取配置时勾选「同时更换 2FA」一次完成")
	}
	if job.liveTimer != nil {
		job.liveTimer.Stop()
		job.liveTimer = nil
	}
	acc := job.liveAcc
	includeSensitive := job.liveReq.IncludeSensitive
	idx := job.liveIdx
	job.liveSess = nil
	job.liveExpires = time.Time{}
	job.liveAcc = GPTAccountInput{}
	job.liveReq = codexJobRequest{}
	job.rotating = true
	job.Status = "running"
	job.Prompt = ""
	job.UpdatedAt = time.Now()
	if idx >= 0 && idx < len(job.Results) {
		job.Results[idx].Status = "running"
		job.Results[idx].Step = "复用已有会话进入安全设置"
		job.Results[idx].Message = ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	job.cancel = cancel
	job.mu.Unlock()

	job.setActiveSession(sess)
	go func() {
		defer func() {
			job.clearActiveSession(sess)
			cancel()
			sess.Close()
			job.scheduleAutoPurge(m)
		}()
		ep := m.getEndpoints()

		oldSecret := ""
		if strings.TrimSpace(acc.TOTPSecret) != "" {
			if norm, err := NormalizeTOTPSecret(acc.TOTPSecret); err == nil {
				oldSecret = norm
			}
		}

		job.addLog(acc.Email, "正在复用已登录会话进入 ChatGPT 安全设置更换 2FA（无需重新登录）")
		if err := sess.Navigate(ctx, ep.ChatGPTSecurityURL); err != nil {
			finalStatus := "failed"
			if errors.Is(err, context.Canceled) || ctx.Err() == context.Canceled {
				finalStatus = "cancelled"
			}
			job.mu.Lock()
			job.rotating = false
			job.Status = finalStatus
			job.Results[idx].Status = finalStatus
			job.Results[idx].Step = "更换 2FA 失败"
			job.Results[idx].Message = "打开安全设置失败: " + err.Error()
			job.UpdatedAt = time.Now()
			job.mu.Unlock()
			return
		}

		newSecret, recoveryCode, err := m.driveMFARotation(ctx, ep, sess, job, idx, acc, oldSecret)
		if err != nil {
			finalStatus := "failed"
			step := "更换 2FA 失败"
			if errors.Is(err, context.Canceled) || ctx.Err() == context.Canceled {
				finalStatus = "cancelled"
				step = "已取消"
			}
			job.mu.Lock()
			job.rotating = false
			job.Status = finalStatus
			job.Results[idx].Status = finalStatus
			job.Results[idx].Step = step
			job.Results[idx].Message = err.Error()
			job.UpdatedAt = time.Now()
			job.mu.Unlock()
			job.addLog(acc.Email, "同会话换绑 2FA 未完成: "+err.Error())
			return
		}

		otpauthURI, qrDataURL, err := RenderTOTPQRDataURL(acc.Email, newSecret)
		if err != nil {
			job.mu.Lock()
			job.rotating = false
			job.Status = "failed"
			job.Results[idx].Status = "failed"
			job.Results[idx].Step = "生成二维码失败"
			job.Results[idx].Message = err.Error()
			job.UpdatedAt = time.Now()
			job.mu.Unlock()
			return
		}

		job.mu.Lock()
		job.Results[idx].NewTOTPSecret = newSecret
		job.Results[idx].OTPAuthURI = otpauthURI
		job.Results[idx].QRDataURL = qrDataURL
		job.Results[idx].RecoveryCode = recoveryCode
		if job.Results[idx].Extracted != nil && includeSensitive {
			job.Results[idx].Extracted.TwoFactorSecret = newSecret
		}
		job.UpdatedAt = time.Now()
		hook := job.on2FARotated
		job.mu.Unlock()

		var vaultSaved *bool
		var vaultErrMsg string
		if hook != nil {
			persisted, hookErr := hook(acc.Email, newSecret, recoveryCode)
			if hookErr != nil {
				f := false
				vaultSaved = &f
				vaultErrMsg = hookErr.Error()
			} else if persisted {
				tVal := true
				vaultSaved = &tVal
			}
		}

		job.mu.Lock()
		job.Results[idx].VaultSaved = vaultSaved
		job.Results[idx].VaultError = vaultErrMsg
		job.rotating = false
		job.Prompt = ""
		job.UpdatedAt = time.Now()
		if vaultErrMsg != "" {
			job.Results[idx].Status = "failed"
			job.Results[idx].Step = "新 2FA 已生效但回写加密库失败"
			job.Results[idx].Message = "新 2FA 已在外部账号生效，但回写加密库失败（请立即复制或扫码备份新密钥）：" + vaultErrMsg
			job.Status = "failed"
			job.mu.Unlock()
			job.addLog(acc.Email, "警告：同会话 2FA 已在外部生效，但回写加密库失败: "+vaultErrMsg)
			return
		}
		job.Results[idx].Status = "success"
		job.Results[idx].Step = "提取与 2FA 换绑全部完成"
		if vaultSaved != nil && *vaultSaved {
			job.Results[idx].Message = "已复用会话完成 2FA 更换并自动回写加密库"
		} else {
			job.Results[idx].Message = "已复用会话完成 2FA 更换并校验生效"
		}
		job.Status = "completed"
		job.mu.Unlock()
		job.addLog(acc.Email, "同会话 2FA 更换完成并已确认生效")

		_ = s
	}()
	return nil
}

func (m *codexAutomationManager) performOAuthInSession(
	ctx context.Context,
	s *Server,
	ep codexAutomationEndpoints,
	sess *cdpSession,
	job *codexJob,
	idx int,
	acc GPTAccountInput,
	req codexJobRequest,
	reuseExistingLogin bool,
) error {
	callbackPort := ep.CallbackPort
	listener, listenErr := startLocalCallbackListener(callbackPort)
	if listenErr == nil {
		defer listener.Close()
		callbackPort = listener.port
		job.addLog(acc.Email, fmt.Sprintf("本地 OAuth 回调监听已就绪: localhost:%d", callbackPort))
	} else {
		if callbackPort == 0 {
			callbackPort = 1455
		}
		job.addLog(acc.Email, fmt.Sprintf("端口 %d 已被占用，将通过浏览器事件直接捕获回调", callbackPort))
	}

	redirectURI := fmt.Sprintf("http://localhost:%d/auth/callback", callbackPort)
	verifier, err := randomHex(32)
	if err != nil {
		return err
	}
	state, err := randomHex(24)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(verifier))
	params := url.Values{
		"client_id":                  {codexOAuthClient},
		"response_type":              {"code"},
		"scope":                      {"openid profile email offline_access"},
		"redirect_uri":               {redirectURI},
		"state":                      {state},
		"code_challenge_method":      {"S256"},
		"code_challenge":             {base64.RawURLEncoding.EncodeToString(digest[:])},
		"id_token_add_organizations": {"true"},
		"codex_cli_simplified_flow":  {"true"},
	}
	if !reuseExistingLogin {
		params.Set("prompt", "login")
	}
	authURL := ep.AuthorizeURL + "?" + params.Encode()

	sess.ResetCallbackMatch(fmt.Sprintf("localhost:%d/auth/callback", callbackPort))
	job.setAccountProgress(idx, 20)
	job.setAccountState(idx, "running", "打开 OpenAI OAuth 登录页", "", "running", "")
	job.addLog(acc.Email, "正在导航至 OpenAI OAuth 授权地址")
	if err := sess.Navigate(ctx, authURL); err != nil {
		return fmt.Errorf("打开授权页失败: %w", err)
	}

	callbackURL, err := m.driveOAuthLoginUntilCallback(ctx, s, ep, sess, listener, job, idx, acc, redirectURI)
	if err != nil {
		return err
	}

	code, err := extractOAuthCodeForRedirect(callbackURL, state, redirectURI)
	if err != nil {
		return fmt.Errorf("OAuth 回调参数校验失败: %w", err)
	}

	job.setAccountProgress(idx, 80)
	job.setAccountState(idx, "running", "换取 OAuth Token", "", "running", "")
	job.addLog(acc.Email, "已获取授权码，正在换取 access_token 与 refresh_token")

	extracted, err := exchangeCodexTokenWithProxy(ctx, s.client, ep.TokenURL, code, verifier, redirectURI, req.Proxy, acc, req.IncludeSensitive)
	if err != nil {
		return fmt.Errorf("换取 OAuth Token 失败: %w", err)
	}
	job.setAccountProgress(idx, 90)

	importedToPool := false
	targetPoolID := req.PoolGroupID
	if targetPoolID <= 0 && req.AutoAddToGateway && s != nil && s.store != nil {
		resolvedID, poolErr := s.store.ensureDefaultCodexPool(ctx, job.OwnerID)
		if poolErr != nil {
			job.addLog(acc.Email, "自动准备默认 Codex 分组失败（不影响导出 JSON）: "+poolErr.Error())
		} else {
			targetPoolID = resolvedID
		}
	}
	if targetPoolID > 0 && s != nil && s.store != nil {
		cred := extracted.toSubscriptionCredential()
		if cred.valid(codexProtocol, time.Now()) {
			tx, txErr := s.store.pool.Begin(ctx)
			if txErr == nil {
				// Use replaceCredential=false so auto-import never silently overwrites shared credentials in other groups (P1-06).
				txErr = s.store.attachSubscriptionAccount(ctx, tx, targetPoolID, codexProtocol, cred, false)
				if txErr == nil {
					txErr = tx.Commit(ctx)
				} else {
					_ = tx.Rollback(ctx)
				}
			}
			if txErr != nil {
				job.addLog(acc.Email, "导入 Sakura 订阅分组失败: "+txErr.Error())
			} else {
				importedToPool = true
				job.addLog(acc.Email, fmt.Sprintf("已自动添加到 Sakura 网关 Codex 分组 #%d", targetPoolID))
			}
		}
	}

	// Auto-upload to CPA / Sub2API / Cockpit if enabled in integrations.
	if s != nil && s.store != nil {
		if _, cpaCfg, subCfg, cockpitCfg, cfgErr := s.store.loadAllCodexIntegrations(ctx); cfgErr == nil {
			if cpaCfg.Enabled && cpaCfg.BaseURL != "" && cpaCfg.ManagementKey != "" {
				if upErr := uploadTokenToCPA(ctx, s.client, cpaCfg, extracted); upErr != nil {
					job.addLog(acc.Email, "[CPA] 自动上传失败: "+upErr.Error())
				} else {
					job.addLog(acc.Email, "[CPA] 已自动上传凭证到 CPA 后端")
				}
			}
			if subCfg.Enabled && subCfg.BaseURL != "" && subCfg.AdminEmail != "" && subCfg.AdminPassword != "" {
				if upErr := uploadTokenToSub2API(ctx, s.client, subCfg, extracted); upErr != nil {
					job.addLog(acc.Email, "[Sub2API] 自动上传失败: "+upErr.Error())
				} else {
					job.addLog(acc.Email, "[Sub2API] 已自动上传账号到 Sub2API 实例")
				}
			}
			if cockpitCfg.Enabled && cockpitCfg.BaseURL != "" {
				if upErr := uploadTokensToCockpit(ctx, s.client, cockpitCfg, []CodexExtractedAccount{extracted}); upErr != nil {
					job.addLog(acc.Email, "[Cockpit] 自动上传失败: "+upErr.Error())
				} else {
					job.addLog(acc.Email, "[Cockpit] 已自动上传配置到 Cockpit 接收端")
				}
			}
		}
	}

	cpaFilename := BuildCPACredentialFilename(extracted.Email)
	cpaJSON := ""
	if b, err := json.MarshalIndent(BuildCPAExport(extracted), "", "  "); err == nil {
		cpaJSON = string(b)
	}

	job.mu.Lock()
	job.Results[idx].Status = "success"
	job.Results[idx].Progress = 100
	job.Results[idx].Step = "提取完成"
	job.Results[idx].Message = "已生成 Sub2API、Cockpit Tools 与 CPA 导入配置"
	job.Results[idx].AccountID = extracted.AccountID
	job.Results[idx].UserID = extracted.UserID
	job.Results[idx].PlanType = extracted.PlanType
	job.Results[idx].ExpiresAt = extracted.ExpiresAt
	job.Results[idx].ImportedToPool = importedToPool
	job.Results[idx].RefreshToken = extracted.RefreshToken
	job.Results[idx].CPAFilename = cpaFilename
	job.Results[idx].CPAJSON = cpaJSON
	job.Results[idx].Extracted = &extracted
	job.Prompt = ""
	job.UpdatedAt = time.Now()
	job.mu.Unlock()
	job.addLog(acc.Email, "OAuth Token 提取成功，Sub2API / Cockpit Tools / CPA 配置已就绪")
	return nil
}

func extractOAuthCodeForRedirect(rawCallback, expectedState, expectedRedirect string) (string, error) {
	cbURL, err := url.Parse(strings.TrimSpace(rawCallback))
	if err != nil {
		return "", err
	}
	expURL, err := url.Parse(expectedRedirect)
	if err != nil {
		return "", err
	}
	if cbURL.Scheme != expURL.Scheme || !strings.EqualFold(cbURL.Host, expURL.Host) || cbURL.Path != expURL.Path {
		return "", errors.New("回调地址与 redirect_uri 不匹配")
	}
	q := cbURL.Query()
	if errCode := q.Get("error"); errCode != "" {
		return "", fmt.Errorf("上游返回授权错误: %s", sanitizeUpstreamMessage(errCode))
	}
	if q.Get("state") != expectedState {
		return "", errors.New("OAuth state 校验失败")
	}
	code := q.Get("code")
	if code == "" {
		return "", errors.New("回调中缺少 code")
	}
	return code, nil
}

func exchangeCodexTokenWithProxy(
	ctx context.Context,
	baseClient *http.Client,
	tokenEndpoint, code, verifier, redirectURI, proxyAddr string,
	acc GPTAccountInput,
	includeSensitive bool,
) (CodexExtractedAccount, error) {
	params := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {codexOAuthClient},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {redirectURI},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(params.Encode()))
	if err != nil {
		return CodexExtractedAccount{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	client := baseClient
	if strings.TrimSpace(proxyAddr) != "" {
		proxyURL, err := url.Parse(strings.TrimSpace(proxyAddr))
		if err != nil {
			return CodexExtractedAccount{}, fmt.Errorf("代理地址无效: %w", err)
		}
		client = &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyURL(proxyURL),
			},
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := client.Do(req.WithContext(reqCtx))
	if err != nil {
		return CodexExtractedAccount{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return CodexExtractedAccount{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return CodexExtractedAccount{}, fmt.Errorf("Token 接口返回 HTTP %d", resp.StatusCode)
	}
	var token struct {
		Access    string `json:"access_token"`
		Refresh   string `json:"refresh_token"`
		IDToken   string `json:"id_token"`
		ExpiresIn int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &token); err != nil {
		return CodexExtractedAccount{}, err
	}
	if token.Access == "" {
		return CodexExtractedAccount{}, errors.New("上游未返回 access_token")
	}
	expiresAt := time.Now().Unix() + token.ExpiresIn
	if token.ExpiresIn <= 0 {
		expiresAt = 0
	}
	out := CodexExtractedAccount{
		AccessToken:  token.Access,
		RefreshToken: token.Refresh,
		IDToken:      token.IDToken,
		ClientID:     codexOAuthClient,
		Email:        acc.Email,
		AccountName:  acc.Email,
		ExpiresAt:    expiresAt,
		LastRefresh:  time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
	}
	// Only keep password/2FA/note on result object when explicitly opted in (P1-03).
	if includeSensitive {
		out.AccountPassword = acc.Password
		out.TwoFactorSecret = acc.TOTPSecret
		out.AccountNote = acc.Note
	}
	out.normalize()
	if out.AccountID == "" {
		return CodexExtractedAccount{}, errors.New("无法从 Token 中解析 chatgpt_account_id")
	}
	return out, nil
}

type authPageState struct {
	URL                 string `json:"url"`
	Title               string `json:"title"`
	HasHumanChallenge   bool   `json:"hasHumanChallenge"`
	HasEmail            bool   `json:"hasEmail"`
	HasPassword         bool   `json:"hasPassword"`
	HasCode             bool   `json:"hasCode"`
	IsTOTP              bool   `json:"isTotp"`
	IsEmailCode         bool   `json:"isEmailCode"`
	HasSwitchToPassword bool   `json:"hasSwitchToPassword"`
	HasSwitchToCode     bool   `json:"hasSwitchToCode"`
	HasConsent          bool   `json:"hasConsent"`
	HasLoginButton      bool   `json:"hasLoginButton"`
	IsChatGPTReady      bool   `json:"isChatgptReady"`
	ErrorText           string `json:"errorText"`
}

const jsInspectAuthPage = `(() => {
  const isVisible = el => {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  const qVis = sel => Array.from(document.querySelectorAll(sel)).find(isVisible) || null;
  const bodyText = (document.body ? document.body.innerText : '') || '';
  const lower = bodyText.toLowerCase();
  const url = String(window.location.href || '');
  const lowerUrl = url.toLowerCase();
  const title = String(document.title || '');
  const lowerTitle = title.toLowerCase();

  const emailEl = qVis('input[name="email"], input[type="email"], input[name="username"], input[autocomplete="username"], input#email-input');
  const passwordEl = qVis('input[type="password"], input[name="password"], input[autocomplete="current-password"]');
  const codeEl = qVis('input[name="code"], input[autocomplete="one-time-code"], input[inputmode="numeric"], input[id*="code" i], input[id*="otp" i], input[aria-label*="code" i], input[aria-label*="验证" i], input[data-testid*="code" i]');

  const visibleChallengeEl = qVis('iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile"], iframe[src*="arkoselabs"], iframe[src*="recaptcha"], iframe[src*="hcaptcha"], #challenge-running, #cf-turnstile');
  const hasHumanChallenge = Boolean(
    visibleChallengeEl ||
    lowerTitle.includes('just a moment') ||
    lower.includes('verify you are human') ||
    lower.includes('checking your browser') ||
    bodyText.includes('请确认您是真人') ||
    bodyText.includes('验证您是真人')
  );

  const isTotp = Boolean(codeEl) && (
    lowerUrl.includes('mfa') ||
    lowerUrl.includes('totp') ||
    lowerUrl.includes('two-factor') ||
    (lowerUrl.includes('challenge') && !lowerUrl.includes('email')) ||
    lower.includes('authenticator') ||
    lower.includes('two-factor') ||
    lower.includes('2fa') ||
    bodyText.includes('身份验证器') ||
    bodyText.includes('身份验证应用') ||
    bodyText.includes('验证器应用') ||
    bodyText.includes('验证应用') ||
    bodyText.includes('多因素') ||
    bodyText.includes('双重验证') ||
    bodyText.includes('两步验证')
  );

  const isEmailCode = Boolean(codeEl) && !isTotp && (
    lowerUrl.includes('email-verification') ||
    lower.includes('check your inbox') ||
    lower.includes('sent a code') ||
    lower.includes('resend email') ||
    bodyText.includes('收件箱') ||
    bodyText.includes('重新发送电子邮件') ||
    bodyText.includes('发送的验证码') ||
    bodyText.includes('邮箱验证码')
  );

  const buttons = Array.from(document.querySelectorAll('button, a, [role="button"], input[type="submit"]')).filter(isVisible);
  const btnText = b => ((b.innerText || b.value || b.getAttribute('aria-label') || '')).trim();
  const hasSwitchToPassword = buttons.some(b => {
    const raw = btnText(b);
    const t = raw.toLowerCase();
    return (t.includes('password') && (t.includes('log in') || t.includes('sign in') || t.includes('continue') || t.includes('use'))) ||
      raw.includes('使用密码继续') || raw.includes('使用密码登录') || raw.includes('用密码继续') || raw.includes('用密码登录') || raw.includes('密码登录') || raw.includes('改用密码');
  });
  const hasSwitchToCode = buttons.some(b => {
    const raw = btnText(b);
    const t = raw.toLowerCase();
    return t.includes('one-time code') || t.includes('email code') || t.includes('send code') || (t.includes('code') && (t.includes('log in') || t.includes('sign in') || t.includes('use'))) ||
      raw.includes('验证码登录') || raw.includes('一次性验证码') || raw.includes('使用验证码继续') || raw.includes('一次性代码') || raw.includes('邮箱验证码');
  });

  const hasConsent = !emailEl && !passwordEl && !codeEl && (
    lowerUrl.includes('consent') ||
    lowerUrl.includes('authorize') ||
    lowerUrl.includes('workspace') ||
    lower.includes('codex') ||
    lower.includes('authorize') ||
    lower.includes('select a workspace') ||
    bodyText.includes('授权') ||
    bodyText.includes('选择工作区')
  ) && buttons.some(b => {
    const t = btnText(b).toLowerCase();
    return t === 'continue' || t === 'allow' || t === 'authorize' || t.includes('continue') || t.includes('codex') || btnText(b).includes('继续') || btnText(b).includes('允许') || btnText(b).includes('授权');
  });

  const hasLoginButton = !emailEl && !passwordEl && !codeEl && buttons.some(b => {
    const t = btnText(b).toLowerCase();
    return t === 'log in' || t === 'sign in' || btnText(b) === '登录';
  });

  const isChatgptReady = !emailEl && !passwordEl && !codeEl && !hasHumanChallenge && (
    (lowerUrl.includes('chatgpt.com') || lowerUrl.includes('/mock/chatgpt')) &&
    !lowerUrl.includes('/auth/login') &&
    !hasLoginButton &&
    (Boolean(document.querySelector('[data-testid="profile-button"], #prompt-textarea, [data-testid="settings-security-panel"], [data-sakura-chatgpt-ready="1"]')) || lowerUrl.includes('#settings'))
  );

  let errorText = '';
  const errNodes = Array.from(document.querySelectorAll('[role="alert"], [data-error="true"], .error-message, [class*="error" i]')).filter(isVisible);
  for (const node of errNodes) {
    const t = (node.innerText || '').trim();
    if (t && t.length < 240 && !t.toLowerCase().includes('cookie')) {
      errorText = t;
      break;
    }
  }

  return {
    url,
    title,
    hasHumanChallenge,
    hasEmail: Boolean(emailEl),
    hasPassword: Boolean(passwordEl),
    hasCode: Boolean(codeEl),
    isTotp,
    isEmailCode,
    hasSwitchToPassword,
    hasSwitchToCode,
    hasConsent,
    hasLoginButton,
    isChatgptReady,
    errorText
  };
})()`

func cdpFillInput(ctx context.Context, sess *cdpSession, selectors []string, value string) (bool, error) {
	selJSON, _ := json.Marshal(selectors)
	focusJS := fmt.Sprintf(`(() => {
		const isVisible = el => {
			if (!el) return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden') return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		const selectors = %s;
		for (const sel of selectors) {
			const el = Array.from(document.querySelectorAll(sel)).find(isVisible);
			if (el) {
				el.focus();
				if (typeof el.select === 'function') el.select();
				const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
				if (setter) setter.call(el, '');
				else el.value = '';
				el.dispatchEvent(new Event('input', { bubbles: true }));
				return true;
			}
		}
		return false;
	})()`, string(selJSON))
	var focused bool
	if err := sess.EvalJSON(ctx, focusJS, &focused); err != nil || !focused {
		return false, err
	}
	if err := sess.InsertText(ctx, value); err != nil {
		return false, err
	}
	_ = sess.EvalJSON(ctx, `(() => {
		const el = document.activeElement;
		if (el) {
			el.dispatchEvent(new Event('input', { bubbles: true }));
			el.dispatchEvent(new Event('change', { bubbles: true }));
		}
	})()`, nil)
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-time.After(120 * time.Millisecond):
	}
	return true, nil
}

func cdpClickButton(ctx context.Context, sess *cdpSession, textMatches []string, cssSelectors []string) (bool, error) {
	textsJSON, _ := json.Marshal(textMatches)
	cssJSON, _ := json.Marshal(cssSelectors)
	js := fmt.Sprintf(`(() => {
		const isVisible = el => {
			if (!el || el.disabled) return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		const texts = %s.map(s => s.toLowerCase());
		const selectors = %s;
		const socialRe = /\b(google|apple|microsoft|facebook|github|phone)\b|谷歌|苹果|微软|手机号/i;
		const wantsSocial = texts.some(t => socialRe.test(t));
		const activeForm = document.activeElement && typeof document.activeElement.closest === 'function' ? document.activeElement.closest('form') : null;
		const allCandidates = Array.from(document.querySelectorAll('button, input[type="submit"], [role="button"], a')).filter(isVisible);
		const textOf = el => ((el.innerText || el.value || el.getAttribute('aria-label') || '')).trim().toLowerCase();
		const isExcluded = el => !wantsSocial && socialRe.test(textOf(el));
		const sortByForm = list => {
			if (!activeForm) return list;
			const inForm = list.filter(el => activeForm.contains(el));
			const outside = list.filter(el => !activeForm.contains(el));
			return inForm.concat(outside);
		};
		const candidates = sortByForm(allCandidates.filter(el => !isExcluded(el)));
		let chosen = null;
		// Pass 1: exact text match (prevents "continue" from clicking "Continue with Google/Apple").
		for (const want of texts) {
			for (const el of candidates) {
				if (textOf(el) === want) {
					chosen = el;
					break;
				}
			}
			if (chosen) break;
		}
		// Pass 2: explicit CSS selectors (e.g. button[type="submit"] inside active form).
		if (!chosen) {
			for (const sel of selectors) {
				const matched = sortByForm(Array.from(document.querySelectorAll(sel)).filter(el => isVisible(el) && !isExcluded(el)));
				if (matched.length > 0) {
					chosen = matched[0];
					break;
				}
			}
		}
		// Pass 3: substring text match on non-social candidates.
		if (!chosen) {
			for (const want of texts) {
				for (const el of candidates) {
					if (textOf(el).includes(want)) {
						chosen = el;
						break;
					}
				}
				if (chosen) break;
			}
		}
		if (!chosen) return false;
		chosen.scrollIntoView({ block: 'center', inline: 'center' });
		if (typeof chosen.focus === 'function') chosen.focus();
		chosen.click();
		return true;
	})()`, string(textsJSON), string(cssJSON))
	var clicked bool
	err := sess.EvalJSON(ctx, js, &clicked)
	return clicked, err
}

func sanitizeLogURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func (m *codexAutomationManager) driveOAuthLoginUntilCallback(
	ctx context.Context,
	s *Server,
	ep codexAutomationEndpoints,
	sess *cdpSession,
	listener *localCallbackListener,
	job *codexJob,
	idx int,
	acc GPTAccountInput,
	redirectURI string,
) (string, error) {
	return m.driveLoginLoop(ctx, s, ep, sess, listener, job, idx, acc, redirectURI, false)
}

func (m *codexAutomationManager) driveLoginLoop(
	ctx context.Context,
	s *Server,
	ep codexAutomationEndpoints,
	sess *cdpSession,
	listener *localCallbackListener,
	job *codexJob,
	idx int,
	acc GPTAccountInput,
	redirectURI string,
	stopOnChatGPTReady bool,
) (string, error) {
	emailSubmitted := false
	emailSubmitAttempts := 0
	var lastEmailSubmitAt time.Time
	passwordSubmitted := false
	passwordSubmitAttempts := 0
	var lastPasswordSubmitAt time.Time
	switchPasswordClicked := false
	switchCodeClicked := false
	totpAttempts := 0
	consentClicks := 0
	humanNotified := false
	codePrompted := false
	lastErr := ""
	lastPageKey := ""
	usedEmailCodes := make(map[string]bool)

	var mailCfg codexMailConfig
	if s != nil && s.store != nil {
		if mc, _, _, _, err := s.store.loadAllCodexIntegrations(ctx); err == nil {
			mailCfg = mc
		}
	}
	var mailPollCancel context.CancelFunc
	mailCodeCh := make(chan string, 1)
	stopMailPoll := func() {
		if mailPollCancel != nil {
			mailPollCancel()
			mailPollCancel = nil
		}
	}
	defer stopMailPoll()

	for {
		if ctx.Err() != nil {
			job.setAwaitingInput(false)
			return "", ctx.Err()
		}

		if !stopOnChatGPTReady {
			if listener != nil {
				select {
				case cb := <-listener.callback:
					return cb, nil
				default:
				}
			}
			if cb := sess.ObservedCallbackURL(); cb != "" {
				return cb, nil
			}
		}

		var st authPageState
		if err := sess.EvalJSON(ctx, jsInspectAuthPage, &st); err != nil {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(400 * time.Millisecond):
				continue
			}
		}

		if !stopOnChatGPTReady && redirectURI != "" && strings.Contains(st.URL, "/auth/callback") && strings.Contains(st.URL, "code=") {
			return st.URL, nil
		}

		if st.URL == "" || st.URL == "about:blank" {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(300 * time.Millisecond):
				continue
			}
		}

		// Strict origin verification before touching any form or credentials (P1-04).
		if !isTrustedAutomationURL(st.URL, ep) {
			badURL := sanitizeLogURL(st.URL)
			if badURL != "" {
				return "", fmt.Errorf("浏览器跳转到非受信来源页面（%s），已中止登录以保护凭据安全", badURL)
			}
			return "", errors.New("浏览器跳转到非受信来源页面，已中止登录以保护凭据安全")
		}

		if cleanURL := sanitizeLogURL(st.URL); cleanURL != "" {
			pageKey := cleanURL + "|" + strings.TrimSpace(st.Title)
			if pageKey != lastPageKey {
				lastPageKey = pageKey
				if title := strings.TrimSpace(st.Title); title != "" {
					job.addLog(acc.Email, fmt.Sprintf("当前页面: %s | 标题: %s", cleanURL, sanitizeUpstreamMessage(title)))
				} else {
					job.addLog(acc.Email, "当前页面: "+cleanURL)
				}
			}
		}

		if stopOnChatGPTReady && st.IsChatGPTReady {
			return st.URL, nil
		}

		if st.HasHumanChallenge {
			if !humanNotified {
				humanNotified = true
				msg := "检测到人机验证，请在下方远程浏览器画面（或弹出的浏览器窗口）中手动点击完成验证，通过后将自动继续"
				if isBrowserHeadlessForced() {
					msg = "检测到人机验证，请在下方远程浏览器画面中手动点击完成验证，通过后将自动继续"
				}
				job.setAccountState(idx, "waiting_human", "等待人工完成验证", msg, "waiting_human", msg)
				job.addLog(acc.Email, msg)
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(1 * time.Second):
				continue
			}
		} else if humanNotified {
			humanNotified = false
			job.setAccountState(idx, "running", "已通过验证，继续登录", "", "running", "")
			job.addLog(acc.Email, "验证已通过，继续流程")
		}

		if st.ErrorText != "" && st.ErrorText != lastErr {
			lastErr = st.ErrorText
			low := strings.ToLower(st.ErrorText)
			if strings.Contains(low, "wrong email or password") ||
				strings.Contains(low, "incorrect email") ||
				strings.Contains(low, "invalid credentials") ||
				strings.Contains(low, "account has been deactivated") ||
				strings.Contains(st.ErrorText, "密码错误") ||
				strings.Contains(st.ErrorText, "邮箱或密码不正确") ||
				strings.Contains(st.ErrorText, "电子邮件地址或密码不正确") {
				return "", errors.New("上游登录拒绝：邮箱或密码不正确")
			}
			job.addLog(acc.Email, "页面返回验证提示: "+sanitizeUpstreamMessage(st.ErrorText, acc.Password, acc.TOTPSecret))
		}

		if stopOnChatGPTReady && st.HasLoginButton {
			job.setAccountState(idx, "running", "点击登录 ChatGPT", "", "running", "")
			_, _ = cdpClickButton(ctx, sess, []string{"log in", "sign in", "登录"}, []string{`[data-testid="login-button"]`})
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(900 * time.Millisecond):
				continue
			}
		}

		if st.HasEmail && (!emailSubmitted || (emailSubmitAttempts < 3 && !st.HasPassword && st.ErrorText == "" && time.Since(lastEmailSubmitAt) >= 3500*time.Millisecond)) {
			job.setAccountProgress(idx, 35)
			job.setAccountState(idx, "running", "输入 GPT 邮箱", "", "running", "")
			if !emailSubmitted {
				ok, err := cdpFillInput(ctx, sess, []string{
					`input[name="email"]`, `input[type="email"]`, `input[name="username"]`, `input[autocomplete="username"]`, `input#email-input`,
				}, acc.Email)
				if err != nil || !ok {
					goto loopSleep
				}
				job.addLog(acc.Email, "已填写邮箱，提交继续")
			} else {
				job.addLog(acc.Email, fmt.Sprintf("邮箱页仍未跳转，重试点击「继续」（第 %d 次）", emailSubmitAttempts+1))
			}
			emailSubmitted = true
			emailSubmitAttempts++
			lastEmailSubmitAt = time.Now()
			if !st.HasPassword {
				clicked, _ := cdpClickButton(ctx, sess, []string{"continue", "继续", "next", "下一步"}, []string{`button[type="submit"]`, `input[type="submit"]`})
				if !clicked || emailSubmitAttempts >= 2 {
					_ = sess.DispatchKeyInput(ctx, "Enter", "")
				}
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(1000 * time.Millisecond):
					continue
				}
			}
		}

		// Passwordless one-time code mode (ported from gpt-token-extractor): if password is blank, switch to email code login.
		if st.HasPassword && acc.Password == "" && st.HasSwitchToCode && !switchCodeClicked {
			switchCodeClicked = true
			job.setAccountProgress(idx, 48)
			job.setAccountState(idx, "running", "切换为邮箱验证码登录", "", "running", "")
			job.addLog(acc.Email, "未填写密码，自动切换为邮箱一次性验证码（one-time code）登录")
			_, _ = cdpClickButton(ctx, sess, []string{"log in with a one-time code", "one-time code", "email code", "send code", "使用验证码继续", "验证码登录", "一次性验证码", "一次性代码", "邮箱验证码"}, nil)
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(900 * time.Millisecond):
				continue
			}
		}

		if st.HasPassword && acc.Password != "" && (!passwordSubmitted || (passwordSubmitAttempts < 2 && st.ErrorText == "" && time.Since(lastPasswordSubmitAt) >= 3500*time.Millisecond)) {
			job.setAccountProgress(idx, 50)
			job.setAccountState(idx, "running", "输入 GPT 密码", "", "running", "")
			if !passwordSubmitted {
				ok, err := cdpFillInput(ctx, sess, []string{
					`input[type="password"]`, `input[name="password"]`, `input[autocomplete="current-password"]`,
				}, acc.Password)
				if err != nil || !ok {
					goto loopSleep
				}
				job.addLog(acc.Email, "已填写密码，提交登录")
			} else {
				job.addLog(acc.Email, "密码页仍未跳转，重试提交登录")
			}
			passwordSubmitted = true
			passwordSubmitAttempts++
			lastPasswordSubmitAt = time.Now()
			clicked, _ := cdpClickButton(ctx, sess, []string{"continue", "继续", "log in", "sign in", "登录"}, []string{`button[type="submit"]`, `input[type="submit"]`})
			if !clicked || passwordSubmitAttempts >= 2 {
				_ = sess.DispatchKeyInput(ctx, "Enter", "")
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(1000 * time.Millisecond):
				continue
			}
		}

		if !st.HasPassword && !st.IsTOTP && st.HasSwitchToPassword && !passwordSubmitted && !switchPasswordClicked && acc.Password != "" {
			switchPasswordClicked = true
			job.addLog(acc.Email, "检测到验证码登录页，自动点击「使用密码继续」切换为密码登录")
			_, _ = cdpClickButton(ctx, sess, []string{"continue with password", "log in with password", "sign in with password", "use password", "使用密码继续", "使用密码登录", "用密码继续", "用密码登录", "密码登录", "改用密码"}, nil)
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(900 * time.Millisecond):
				continue
			}
		}

		if st.HasCode {
			if (st.IsTOTP || (!st.IsEmailCode && acc.TOTPSecret != "")) && acc.TOTPSecret != "" && totpAttempts < 3 {
				job.setAccountProgress(idx, 62)
				job.setAccountState(idx, "running", "生成并填写 2FA 验证码", "", "running", "")
				code, err := job.nextTOTPCode(ctx, acc.TOTPSecret)
				if err != nil {
					return "", fmt.Errorf("生成 2FA 验证码失败: %w", err)
				}
				totpAttempts++
				ok, err := cdpFillInput(ctx, sess, []string{
					`input[name="code"]`, `input[autocomplete="one-time-code"]`, `input[inputmode="numeric"]`,
					`input[id*="code" i]`, `input[id*="otp" i]`, `input[aria-label*="code" i]`, `input[aria-label*="验证" i]`,
				}, code)
				if err == nil && ok {
					job.addLog(acc.Email, fmt.Sprintf("已自动填写 6 位 2FA 验证码（第 %d 次）", totpAttempts))
					_, _ = cdpClickButton(ctx, sess, []string{"continue", "verify", "submit", "继续", "验证", "确认"}, []string{`button[type="submit"]`, `input[type="submit"]`})
					select {
					case <-ctx.Done():
						return "", ctx.Err()
					case <-time.After(1100 * time.Millisecond):
						continue
					}
				}
			} else {
				if !codePrompted {
					codePrompted = true
					job.setAccountProgress(idx, 58)
					job.drainInput()
					job.setAwaitingInput(true)
					autoMail := mailConfigMatchesEmail(mailCfg, acc.Email)
					msg := "OpenAI 要求输入邮箱或一次性验证码：可在下方输入验证码提交，或直接打开实时浏览器画面填写"
					if autoMail {
						msg = "正在自动轮询邮箱 API 获取 6 位验证码（也可在下方手动输入立即提交）"
						stopMailPoll()
						pollCtx, pollCancel := context.WithCancel(ctx)
						mailPollCancel = pollCancel
						skipCopy := make(map[string]bool, len(usedEmailCodes))
						for k, v := range usedEmailCodes {
							skipCopy[k] = v
						}
						go func(pCtx context.Context, cfg codexMailConfig, emailAddr string, skip map[string]bool) {
							code, err := pollMailAPIForCode(pCtx, s.client, cfg, emailAddr, skip, func(line string) {
								job.addLog(emailAddr, line)
							})
							if err == nil && code != "" {
								select {
								case mailCodeCh <- code:
								default:
								}
							}
						}(pollCtx, mailCfg, acc.Email, skipCopy)
					}
					job.setAccountState(idx, "waiting_email_code", "等待邮箱验证码", msg, "waiting_email_code", msg)
					job.addLog(acc.Email, msg)
				}
				select {
				case <-ctx.Done():
					stopMailPoll()
					job.setAwaitingInput(false)
					return "", ctx.Err()
				case autoCode := <-mailCodeCh:
					stopMailPoll()
					job.setAwaitingInput(false)
					if autoCode != "" {
						usedEmailCodes[autoCode] = true
						job.setAccountState(idx, "running", "提交邮箱 API 验证码", "", "running", "")
						ok, err := cdpFillInput(ctx, sess, []string{
							`input[name="code"]`, `input[autocomplete="one-time-code"]`, `input[inputmode="numeric"]`,
							`input[id*="code" i]`, `input[id*="otp" i]`, `input[aria-label*="code" i]`, `input[aria-label*="验证" i]`,
						}, autoCode)
						if err == nil && ok {
							job.addLog(acc.Email, "已自动填入邮箱 API 验证码并提交")
							_, _ = cdpClickButton(ctx, sess, []string{"continue", "verify", "继续", "验证"}, []string{`button[type="submit"]`})
							codePrompted = false
						}
					}
				case manualCode := <-job.inputCh:
					stopMailPoll()
					job.setAwaitingInput(false)
					if manualCode != "" {
						usedEmailCodes[manualCode] = true
						job.setAccountState(idx, "running", "提交输入的验证码", "", "running", "")
						ok, err := cdpFillInput(ctx, sess, []string{
							`input[name="code"]`, `input[autocomplete="one-time-code"]`, `input[inputmode="numeric"]`,
							`input[id*="code" i]`, `input[id*="otp" i]`, `input[aria-label*="code" i]`, `input[aria-label*="验证" i]`,
						}, manualCode)
						if err == nil && ok {
							job.addLog(acc.Email, "已填写用户提交的验证码")
							_, _ = cdpClickButton(ctx, sess, []string{"continue", "verify", "继续", "验证"}, []string{`button[type="submit"]`})
							codePrompted = false
						}
					}
				case <-time.After(800 * time.Millisecond):
				}
				continue
			}
		} else if codePrompted {
			stopMailPoll()
			codePrompted = false
			job.setAwaitingInput(false)
		}

		if !stopOnChatGPTReady && st.HasConsent && consentClicks < 4 {
			consentClicks++
			job.setAccountProgress(idx, 72)
			job.setAccountState(idx, "running", "确认 Codex OAuth 授权", "", "running", "")
			job.addLog(acc.Email, "正在确认 OAuth 授权页面")
			_, _ = cdpClickButton(ctx, sess, []string{"allow", "authorize", "continue", "codex", "允许", "授权", "继续"}, []string{`button[type="submit"]`})
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(900 * time.Millisecond):
				continue
			}
		}

	loopSleep:
		select {
		case <-ctx.Done():
			job.setAwaitingInput(false)
			return "", ctx.Err()
		case <-time.After(450 * time.Millisecond):
		}
	}
}

type mfaPageState struct {
	URL                 string `json:"url"`
	ReadyState          string `json:"readyState"`
	StaleMarker         string `json:"staleMarker"`
	IsSecurityPage      bool   `json:"isSecurityPage"`
	HasHumanChallenge   bool   `json:"hasHumanChallenge"`
	HasMFASwitch        bool   `json:"hasMFASwitch"`
	MFASwitchOn         bool   `json:"mfaSwitchOn"`
	HasSecurityTab      bool   `json:"hasSecurityTab"`
	HasSettingsMenuItem bool   `json:"hasSettingsMenuItem"`
	HasProfileButton    bool   `json:"hasProfileButton"`
	HasEnrollModal      bool   `json:"hasEnrollModal"`
	HasDisableButton    bool   `json:"hasDisableButton"`
	HasEnableButton     bool   `json:"hasEnableButton"`
	HasRevealSecretBtn  bool   `json:"hasRevealSecretBtn"`
	SecretCandidate     string `json:"secretCandidate"`
	HasCodeInput        bool   `json:"hasCodeInput"`
	HasConfirmDisable   bool   `json:"hasConfirmDisable"`
	HasDoneButton       bool   `json:"hasDoneButton"`
	RecoveryCode        string `json:"recoveryCode"`
	ErrorText           string `json:"errorText"`
}

const jsMFAContextHelper = `
  const isVisible = el => {
    if (!el) return false;
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const txtOf = el => ((el.innerText || el.getAttribute('aria-label') || '')).trim();
  const mfaKeywordRe = /multi-?factor|two-?factor|authenticator|2fa|mfa|两步验证|多因素|多重验证|身份验证器|验证器应用/i;
  const mfaTestIdRe = /mfa|2fa|totp|two-?factor|multi-?factor|authenticator/i;
  const mfaDisabledTextRe = /\b(not configured|not enabled|disabled|turned off)\b|未配置|未开启|未启用|已关闭/i;
  const nonTotpMethodRe = /\b(sms|text\s*message|phone\s*number|passkey|webauthn)\b|短信|手机号|通行密钥/i;
  const multiItemContainerTags = new Set(['DL', 'UL', 'OL', 'TABLE', 'TBODY', 'THEAD', 'TFOOT', 'MAIN', 'BODY', 'HTML']);
  const multiItemRoles = new Set(['list', 'grid', 'table', 'menu', 'menubar', 'tablist', 'radiogroup']);

  const isSwitchOn = el => {
    if (!el) return false;
    const ac = String(el.getAttribute('aria-checked') || '').toLowerCase();
    if (ac === 'true') return true;
    if (ac === 'false') return false;
    const ds = String(el.getAttribute('data-state') || '').toLowerCase();
    if (ds === 'checked') return true;
    if (ds === 'unchecked') return false;
    return Boolean(el.checked);
  };

  const isInMFAContext = (btn, requireEnabledState) => {
    const tid = String(btn.getAttribute('data-testid') || '');
    const ownText = txtOf(btn);
    const ariaLabel = String(btn.getAttribute('aria-label') || '').trim();

    let namePositive = false;
    let ddPositive = false;
    let trPositive = false;

    // Phase 1A: Veto non-TOTP methods (e.g. SMS / Text message / phone / passkey).
    if (nonTotpMethodRe.test(tid) || nonTotpMethodRe.test(ownText) || nonTotpMethodRe.test(ariaLabel)) {
      return false;
    }

    // Phase 1B: Authoritative primary names (aria-labelledby, <label for>) and descriptions.
    const readIdRefs = attr => {
      const out = [];
      const ids = String(btn.getAttribute(attr) || '').trim().split(/\s+/).filter(Boolean);
      for (const id of ids) {
        const ref = document.getElementById(id);
        if (ref) {
          const t = (ref.innerText || '').trim();
          if (t) out.push(t);
        }
      }
      return out;
    };
    const primaryNames = readIdRefs('aria-labelledby');
    const btnId = String(btn.getAttribute('id') || '').trim();
    if (btnId) {
      for (const lbl of Array.from(document.querySelectorAll('label[for]'))) {
        if (lbl.getAttribute('for') === btnId) {
          const t = (lbl.innerText || '').trim();
          if (t) primaryNames.push(t);
        }
      }
    }
    if (primaryNames.length > 0) {
      const joinedPrimary = primaryNames.join(' ');
      if (nonTotpMethodRe.test(joinedPrimary) || !mfaKeywordRe.test(joinedPrimary)) {
        return false;
      }
      if (requireEnabledState && mfaDisabledTextRe.test(joinedPrimary)) {
        return false;
      }
      namePositive = true;
    }

    const descTexts = readIdRefs('aria-describedby');
    if (descTexts.length > 0) {
      const joinedDesc = descTexts.join(' ');
      if (nonTotpMethodRe.test(joinedDesc)) {
        return false;
      }
      if (requireEnabledState && mfaDisabledTextRe.test(joinedDesc)) {
        return false;
      }
      if (primaryNames.length === 0 && !mfaKeywordRe.test(joinedDesc)) {
        return false;
      }
    }

    // Phase 1C: Description-list (<dl>) group veto.
    const closestDD = btn.closest('dd');
    if (closestDD) {
      let prev = closestDD.previousElementSibling;
      while (prev && prev.tagName === 'DD') {
        prev = prev.previousElementSibling;
      }
      if (!prev || prev.tagName !== 'DT') {
        return false;
      }
      const dtText = (prev.innerText || '').trim();
      if (dtText.length > 200 || nonTotpMethodRe.test(dtText) || !mfaKeywordRe.test(dtText)) {
        return false;
      }
      if (requireEnabledState && mfaDisabledTextRe.test(dtText)) {
        return false;
      }
      for (let sib = prev.nextElementSibling; sib && sib.tagName === 'DD'; sib = sib.nextElementSibling) {
        const ddText = (sib.innerText || '').trim();
        if (nonTotpMethodRe.test(ddText)) {
          return false;
        }
        if (requireEnabledState && mfaDisabledTextRe.test(ddText)) {
          return false;
        }
      }
      ddPositive = true;
    }

    // Phase 1D: Table-row (<tr>) ownership veto.
    const closestTR = btn.closest('tr');
    if (closestTR) {
      const trText = (closestTR.innerText || '').trim();
      if (trText.length > 240 || nonTotpMethodRe.test(trText) || !mfaKeywordRe.test(trText)) {
        return false;
      }
      if (requireEnabledState && mfaDisabledTextRe.test(trText)) {
        return false;
      }
      trPositive = true;
    }

    // Phase 1E: Immediate label-bearing container veto (allows up to 4 hops for switch wrappers).
    let immediateRow = btn.parentElement;
    for (let hop = 0; immediateRow && immediateRow !== document.body && immediateRow !== document.documentElement && hop < 4; hop++) {
      const tag = String(immediateRow.tagName || '').toUpperCase();
      const role = String(immediateRow.getAttribute('role') || '').toLowerCase();
      if (multiItemContainerTags.has(tag) || multiItemRoles.has(role)) {
        immediateRow = null;
        break;
      }
      const rText = (immediateRow.innerText || '').trim();
      if (rText === ownText || rText === '') {
        immediateRow = immediateRow.parentElement;
        continue;
      }
      if (requireEnabledState && mfaDisabledTextRe.test(rText)) {
        return false;
      }
      break;
    }

    // Phase 2: Positive MFA ownership proof.
    if (tid === 'mfa-disable-button' || tid === 'mfa-enable-button' || mfaTestIdRe.test(tid)) {
      return true;
    }
    if (mfaKeywordRe.test(ownText)) {
      return true;
    }
    if (namePositive || ddPositive || trPositive) {
      return true;
    }
    if (!immediateRow || immediateRow === document.body || immediateRow === document.documentElement) {
      return false;
    }
    const rtid = String(immediateRow.getAttribute('data-testid') || '');
    if (/security/i.test(rtid) && !mfaTestIdRe.test(rtid)) {
      return false;
    }
    const rText = (immediateRow.innerText || '').trim();
    const nestedRowCount = immediateRow.querySelectorAll('dt, dd, section, li, tr, article, [role="listitem"], [role="row"]').length;
    if (nestedRowCount > 1 || immediateRow.children.length > 3) {
      return false;
    }
    const visibleControls = Array.from(immediateRow.querySelectorAll('button, [role="button"], a, input[type="checkbox"], [role="switch"]')).filter(isVisible);
    if (visibleControls.length > 1) {
      return false;
    }
    if (nonTotpMethodRe.test(rText)) {
      return false;
    }
    return rText.length <= 240 && mfaKeywordRe.test(rText);
  };
`

const jsInspectMFAPage = `(() => {
` + jsMFAContextHelper + `
  const bodyText = (document.body ? document.body.innerText : '') || '';
  const lower = bodyText.toLowerCase();
  const url = String(window.location.href || '');

  const visibleChallengeEl = Array.from(document.querySelectorAll('iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile"], iframe[src*="arkoselabs"], iframe[src*="recaptcha"], iframe[src*="hcaptcha"]')).find(isVisible);
  const hasHumanChallenge = Boolean(
    visibleChallengeEl ||
    lower.includes('verify you are human') ||
    bodyText.includes('请确认您是真人')
  );

  const buttons = Array.from(document.querySelectorAll('button, [role="button"], a')).filter(isVisible);
  const switches = Array.from(document.querySelectorAll('[role="switch"], input[type="checkbox"]')).filter(isVisible);
  const mfaSwitch = switches.find(sw => isInMFAContext(sw, false)) || null;
  const hasMFASwitch = Boolean(mfaSwitch);
  const mfaSwitchOn = hasMFASwitch ? isSwitchOn(mfaSwitch) : false;

  const securityHeadingRe = /^(security|安全|安全设置|账号安全与登录|账户安全与登录|安全与登录|security\s*&\s*login)$|multi-?factor|two-?factor|authenticator|2fa|mfa|两步验证|多因素|多重验证|账号安全|账户安全/i;
  const hasVisibleSecurityPanel = Array.from(document.querySelectorAll('[data-testid*="security" i], [data-testid*="mfa" i], [data-testid*="2fa" i]')).some(isVisible);
  const hasVisibleSecurityHeading = Array.from(document.querySelectorAll('h1, h2, h3, h4, [role="heading"]')).filter(isVisible).some(h => securityHeadingRe.test((h.innerText || '').trim()));
  const isSecurityPage = hasVisibleSecurityPanel || hasVisibleSecurityHeading || hasMFASwitch;

  // Locate topmost visible dialog (e.g. "移除验证器应用" or "关联验证器应用" stacked over Settings modal).
  const visibleDialogs = Array.from(document.querySelectorAll('[role="alertdialog"], [role="dialog"]')).filter(isVisible);
  let activeDialog = null;
  for (let i = visibleDialogs.length - 1; i >= 0; i--) {
    const d = visibleDialogs[i];
    const hasNested = visibleDialogs.some(other => other !== d && d.contains(other));
    if (!hasNested) {
      activeDialog = d;
      break;
    }
  }
  const activeDialogText = activeDialog ? ((activeDialog.innerText || '').trim()) : '';
  const activeDialogLower = activeDialogText.toLowerCase();
  const activeDialogButtons = activeDialog ? Array.from(activeDialog.querySelectorAll('button, [role="button"], a')).filter(isVisible) : [];

  const hasTextDisableButton = buttons.some(b => {
    if (b.getAttribute('role') === 'switch') return false;
    if (!isInMFAContext(b, true)) return false;
    const raw = txtOf(b);
    const t = raw.toLowerCase();
    return b.getAttribute('data-testid') === 'mfa-disable-button' ||
      t === 'turn off' || t === 'disable' || t === 'delete' || t === 'remove' ||
      t.includes('turn off mfa') || t.includes('disable mfa') || t.includes('delete mfa') || t.includes('remove mfa') ||
      t.includes('disable two-factor') || t.includes('disable multi-factor') || t.includes('remove authenticator') ||
      raw.includes('关闭两步验证') || raw.includes('删除两步验证') || raw.includes('移除验证器') || raw.includes('删除验证器') ||
      raw === '关闭' || raw === '停用' || raw === '删除' || raw === '移除' || raw === '解绑';
  });

  const hasTextEnableButton = buttons.some(b => {
    if (b.getAttribute('role') === 'switch') return false;
    if (!isInMFAContext(b, false)) return false;
    const raw = txtOf(b);
    const t = raw.toLowerCase();
    return b.getAttribute('data-testid') === 'mfa-enable-button' ||
      t === 'enable' || t === 'turn on' || t === 'set up' || t === 'add' || t === 'configure' ||
      t.includes('enable mfa') || t.includes('enable two-factor') || t.includes('enable multi-factor') ||
      t.includes('add authenticator') || t.includes('set up authenticator') ||
      raw.includes('开启两步验证') || raw.includes('添加验证器') || raw.includes('重新添加') || raw.includes('设置两步验证') ||
      raw === '开启' || raw === '启用' || raw === '添加' || raw === '设置';
  });

  const hasDisableButton = (hasMFASwitch && mfaSwitchOn) || hasTextDisableButton;
  const hasEnableButton = (hasMFASwitch && !mfaSwitchOn) || hasTextEnableButton;

  const isRemoveModal = Boolean(
    activeDialog &&
    /移除验证器|删除验证器|停用验证器|关闭两步验证|remove authenticator|delete authenticator|disable two-?factor|disable multi-?factor|turn off/i.test(activeDialogText) &&
    !/关联验证器|link authenticator|set up authenticator|输入\s*6\s*位验证码|6-?digit/i.test(activeDialogText)
  );

  const hasConfirmDisable = buttons.some(b => {
    const raw = txtOf(b);
    const t = raw.toLowerCase();
    return b.getAttribute('data-testid') === 'mfa-confirm-disable' ||
      t.includes('confirm disable') || t.includes('yes, turn off') || t.includes('remove authenticator') ||
      t.includes('confirm delete') || t.includes('yes, delete') || t.includes('yes, remove') ||
      raw.includes('确认关闭') || raw.includes('确认停用') || raw.includes('确认删除') || raw.includes('确认移除');
  }) || (isRemoveModal && activeDialogButtons.some(b => {
    const raw = txtOf(b);
    const t = raw.toLowerCase();
    return raw === '移除' || raw === '删除' || raw === '确认' || raw === '停用' ||
      t === 'remove' || t === 'delete' || t === 'confirm' || t === 'turn off' || t === 'disable';
  }));

  const hasDoneButton = buttons.some(b => {
    const t = txtOf(b).toLowerCase();
    return b.getAttribute('data-testid') === 'mfa-done-button' ||
      t === 'done' || t === 'finish' || t.includes('i have saved') || txtOf(b) === '完成' || txtOf(b).includes('已保存');
  });

  let secretCandidate = '';
  const otpLink = document.querySelector('a[href^="otpauth://"], [data-otpauth]');
  if (otpLink) {
    secretCandidate = otpLink.getAttribute('href') || otpLink.getAttribute('data-otpauth') || '';
  }
  const extractBase32FromText = raw => {
    const trimmed = String(raw || '').trim();
    if (!trimmed || trimmed.length > 96) return '';
    if (trimmed.toLowerCase().startsWith('otpauth://')) return trimmed;
    if (!/^[A-Z2-7\s-]+$/.test(trimmed)) return '';
    const compact = trimmed.replace(/[\s-]/g, '');
    if (!/^[A-Z2-7]{16,64}$/.test(compact)) return '';
    if (/[2-7]/.test(compact) || compact.length >= 24) return compact;
    return '';
  };
  if (!secretCandidate) {
    const secretNodes = Array.from(document.querySelectorAll('[data-testid*="secret" i], [data-totp-secret], code, pre, kbd, [class*="secret" i], [class*="mono" i]')).filter(isVisible);
    for (const node of secretNodes) {
      const val = (node.getAttribute('data-totp-secret') || node.value || node.innerText || '').trim();
      const hit = extractBase32FromText(val);
      if (hit) {
        secretCandidate = hit;
        break;
      }
    }
  }
  if (!secretCandidate && activeDialog) {
    const dialogNodes = Array.from(activeDialog.querySelectorAll('div, span, p, strong, b, code, pre, input[readonly]')).filter(isVisible);
    for (const node of dialogNodes) {
      if (node.children && node.children.length > 1) continue;
      const val = (node.getAttribute('data-totp-secret') || node.value || node.innerText || '').trim();
      const hit = extractBase32FromText(val);
      if (hit) {
        secretCandidate = hit;
        break;
      }
    }
  }

  // Only click "reveal manual key" when the Base32 secret is NOT yet displayed (never click "复制密钥" or "改用显示二维码").
  const hasRevealSecretBtn = !secretCandidate && buttons.some(b => {
    const raw = txtOf(b);
    const t = raw.toLowerCase();
    if (raw.includes('二维码') || raw.includes('复制密钥') || t.includes('qr code') || t.includes('copy key')) {
      return false;
    }
    return b.getAttribute('data-testid') === 'mfa-reveal-secret' ||
      t.includes('trouble scanning') || t.includes("can't scan") || t.includes('enter code manually') ||
      t.includes('enter key manually') || t.includes('enter setup key') || t.includes('use setup key') ||
      t.includes('show key') || t.includes('manual') ||
      raw.includes('无法扫描') || raw.includes('无法扫码') || raw.includes('手动输入') || raw.includes('手动设置') ||
      raw.includes('改用密钥') || raw.includes('显示密钥') || raw.includes('获取密钥') || raw.includes('查看密钥') || raw.includes('使用密钥');
  });

  let recoveryCode = '';
  const recNode = Array.from(document.querySelectorAll('[data-testid*="recovery" i], [data-recovery-code], [class*="recovery" i] code, [class*="recovery" i] pre')).find(isVisible);
  if (recNode) {
    recoveryCode = (recNode.getAttribute('data-recovery-code') || recNode.innerText || '').trim();
  }

  const codeSelector = 'input[name="code"], input[autocomplete="one-time-code"], input[inputmode="numeric"], input[id*="code" i], input[id*="otp" i], input[data-testid*="mfa-code" i], input[placeholder*="验证码"], input[placeholder*="6 位"], input[placeholder*="6-digit" i], input[placeholder*="code" i], input[aria-label*="验证码"], input[aria-label*="code" i]';
  let codeEl = (activeDialog ? Array.from(activeDialog.querySelectorAll(codeSelector)).find(isVisible) : null) ||
    Array.from(document.querySelectorAll(codeSelector)).find(isVisible) || null;
  if (!codeEl && activeDialog && /关联验证器|验证器应用|authenticator|6\s*位|6-?digit|验证码|verification code/i.test(activeDialogText)) {
    codeEl = Array.from(activeDialog.querySelectorAll('input[type="text"], input[type="tel"], input[type="number"], input:not([type])')).find(el => isVisible(el) && !el.readOnly && !el.disabled) || null;
  }

  const hasEnrollModal = Boolean(
    activeDialog &&
    (/关联验证器|设置验证器|link authenticator|set up authenticator|输入\s*6\s*位验证码|6-?digit/i.test(activeDialogText) ||
      (Boolean(secretCandidate) && Boolean(codeEl)))
  );

  // Settings navigation helpers when ChatGPT lands on main screen or another Settings tab.
  const tabCandidates = Array.from(document.querySelectorAll('button, [role="tab"], [role="menuitem"], a')).filter(isVisible);
  const hasSecurityTab = tabCandidates.some(el => {
    const raw = txtOf(el);
    const t = raw.toLowerCase();
    return raw === '账号安全与登录' || raw === '账户安全与登录' || raw === '安全与登录' || raw === '安全' || raw === '安全设置' ||
      t === 'security' || t === 'security & login';
  });
  const hasSettingsMenuItem = tabCandidates.some(el => {
    const raw = txtOf(el);
    const t = raw.toLowerCase();
    return raw === '设置' || t === 'settings';
  });
  const hasProfileButton = Boolean(
    Array.from(document.querySelectorAll('[data-testid="profile-button"], [data-testid="accounts-profile-button"], button[aria-label*="profile" i], button[aria-label*="account" i], button[aria-label*="个人资料"], button[aria-label*="账号"], button[aria-label*="账户"]')).find(isVisible)
  );

  let errorText = '';
  const errNodes = Array.from(document.querySelectorAll('[role="alert"], [data-error="true"], .error-message, [class*="error" i]')).filter(isVisible);
  for (const node of errNodes) {
    const t = (node.innerText || '').trim();
    if (t && t.length < 240 && !t.toLowerCase().includes('cookie')) {
      errorText = t;
      break;
    }
  }

  return {
    url,
    readyState: String(document.readyState || ''),
    staleMarker: typeof window.__sakura_recheck_stale === 'string' ? window.__sakura_recheck_stale : '',
    isSecurityPage,
    hasHumanChallenge,
    hasMFASwitch,
    mfaSwitchOn,
    hasSecurityTab,
    hasSettingsMenuItem,
    hasProfileButton,
    hasEnrollModal,
    hasDisableButton,
    hasEnableButton,
    hasRevealSecretBtn,
    secretCandidate,
    hasCodeInput: Boolean(codeEl),
    hasConfirmDisable,
    hasDoneButton,
    recoveryCode,
    errorText
  };
})()`

func cdpToggleMFASwitch(ctx context.Context, sess *cdpSession, expectCurrentlyOn bool) (bool, error) {
	wantOn := "false"
	if expectCurrentlyOn {
		wantOn = "true"
	}
	js := `(() => {` + jsMFAContextHelper + `
		const expectOn = ` + wantOn + `;
		const switches = Array.from(document.querySelectorAll('[role="switch"], input[type="checkbox"]')).filter(isVisible);
		const target = switches.find(sw => isInMFAContext(sw, false) && isSwitchOn(sw) === expectOn);
		if (!target) return false;
		target.scrollIntoView({ block: 'center', inline: 'center' });
		if (typeof target.focus === 'function') target.focus();
		target.click();
		return true;
	})()`
	var clicked bool
	err := sess.EvalJSON(ctx, js, &clicked)
	return clicked, err
}

func cdpClickDialogButton(ctx context.Context, sess *cdpSession, textMatches []string, cssSelectors []string) (bool, error) {
	textsJSON, _ := json.Marshal(textMatches)
	cssJSON, _ := json.Marshal(cssSelectors)
	js := fmt.Sprintf(`(() => {
		const isVisible = el => {
			if (!el || el.disabled) return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		const visibleDialogs = Array.from(document.querySelectorAll('[role="alertdialog"], [role="dialog"]')).filter(isVisible);
		let root = null;
		for (let i = visibleDialogs.length - 1; i >= 0; i--) {
			const d = visibleDialogs[i];
			const hasNested = visibleDialogs.some(other => other !== d && d.contains(other));
			if (!hasNested) {
				root = d;
				break;
			}
		}
		if (!root) return false;
		const texts = %s.map(s => s.toLowerCase());
		const selectors = %s;
		const candidates = Array.from(root.querySelectorAll('button, input[type="submit"], [role="button"], a')).filter(isVisible);
		const textOf = el => ((el.innerText || el.value || el.getAttribute('aria-label') || '')).trim().toLowerCase();
		let chosen = null;
		for (const want of texts) {
			for (const el of candidates) {
				if (textOf(el) === want) { chosen = el; break; }
			}
			if (chosen) break;
		}
		if (!chosen) {
			for (const sel of selectors) {
				const matched = Array.from(root.querySelectorAll(sel)).filter(isVisible);
				if (matched.length > 0) { chosen = matched[0]; break; }
			}
		}
		if (!chosen) {
			for (const want of texts) {
				for (const el of candidates) {
					if (textOf(el).includes(want)) { chosen = el; break; }
				}
				if (chosen) break;
			}
		}
		if (!chosen) return false;
		chosen.scrollIntoView({ block: 'center', inline: 'center' });
		if (typeof chosen.focus === 'function') chosen.focus();
		chosen.click();
		return true;
	})()`, string(textsJSON), string(cssJSON))
	var clicked bool
	err := sess.EvalJSON(ctx, js, &clicked)
	if err == nil && clicked {
		return true, nil
	}
	return cdpClickButton(ctx, sess, textMatches, cssSelectors)
}

func cdpFillMFACodeInput(ctx context.Context, sess *cdpSession, code string) (bool, error) {
	selectors := []string{
		`input[name="code"]`,
		`input[autocomplete="one-time-code"]`,
		`input[inputmode="numeric"]`,
		`input[id*="code" i]`,
		`input[id*="otp" i]`,
		`input[data-testid*="mfa-code" i]`,
		`input[placeholder*="验证码"]`,
		`input[placeholder*="6 位"]`,
		`input[placeholder*="6-digit" i]`,
		`input[placeholder*="code" i]`,
		`input[aria-label*="验证码"]`,
		`input[aria-label*="code" i]`,
		`[role="dialog"] input[type="text"]`,
		`[role="dialog"] input[type="tel"]`,
		`[role="dialog"] input[type="number"]`,
		`[role="dialog"] input:not([type])`,
	}
	return cdpFillInput(ctx, sess, selectors, code)
}

func matchesSecurityEndpoint(curURL, expectedURL string) bool {
	cu, err1 := url.Parse(strings.TrimSpace(curURL))
	eu, err2 := url.Parse(strings.TrimSpace(expectedURL))
	if err1 != nil || err2 != nil {
		return false
	}
	ck, ok1 := normalizeOriginKey(curURL)
	ek, ok2 := normalizeOriginKey(expectedURL)
	if !ok1 || !ok2 || ck != ek {
		return false
	}
	cPath := strings.TrimRight(cu.Path, "/")
	ePath := strings.TrimRight(eu.Path, "/")
	if cPath != ePath {
		return false
	}
	return strings.EqualFold(cu.Fragment, eu.Fragment)
}

var base32TokenRE = regexp.MustCompile(`^[A-Z2-7]{16,64}$`)

func (m *codexAutomationManager) runRotate2FASingle(
	ctx context.Context,
	s *Server,
	ep codexAutomationEndpoints,
	job *codexJob,
	idx int,
	acc GPTAccountInput,
	req codexJobRequest,
	alsoExtract bool,
) error {
	oldSecret := ""
	if strings.TrimSpace(acc.TOTPSecret) != "" {
		norm, err := NormalizeTOTPSecret(acc.TOTPSecret)
		if err != nil {
			return fmt.Errorf("当前 2FA 密钥无效: %w", err)
		}
		oldSecret = norm
		acc.TOTPSecret = norm
	}

	sess, err := launchCDPSession(ctx, cdpLaunchOptions{
		Proxy:         req.Proxy,
		Headless:      req.Headless,
		CallbackMatch: "/auth/callback",
	})
	if err != nil {
		return err
	}
	job.setActiveSession(sess)
	defer func() {
		job.clearActiveSession(sess)
		sess.Close()
	}()
	job.addLog(acc.Email, "独立浏览器会话已启动，准备登录 ChatGPT 更换 2FA")

	job.setAccountState(idx, "running", "登录 ChatGPT", "", "running", "")
	if err := sess.Navigate(ctx, ep.ChatGPTLoginURL); err != nil {
		return fmt.Errorf("打开 ChatGPT 登录页失败: %w", err)
	}
	if _, err := m.driveLoginLoop(ctx, s, ep, sess, nil, job, idx, acc, "", true); err != nil {
		return fmt.Errorf("登录 ChatGPT 失败: %w", err)
	}
	job.addLog(acc.Email, "已登录 ChatGPT，正在进入安全设置（Security）")

	job.setAccountState(idx, "running", "进入安全设置页面", "", "running", "")
	if err := sess.Navigate(ctx, ep.ChatGPTSecurityURL); err != nil {
		return fmt.Errorf("打开安全设置失败: %w", err)
	}

	newSecret, recoveryCode, err := m.driveMFARotation(ctx, ep, sess, job, idx, acc, oldSecret)
	if err != nil {
		return err
	}

	otpauthURI, qrDataURL, err := RenderTOTPQRDataURL(acc.Email, newSecret)
	if err != nil {
		return fmt.Errorf("生成新 2FA 二维码失败: %w", err)
	}

	job.mu.Lock()
	job.Results[idx].NewTOTPSecret = newSecret
	job.Results[idx].OTPAuthURI = otpauthURI
	job.Results[idx].QRDataURL = qrDataURL
	job.Results[idx].RecoveryCode = recoveryCode
	job.UpdatedAt = time.Now()
	hook := job.on2FARotated
	job.mu.Unlock()

	var vaultSaved *bool
	if hook != nil {
		persisted, hookErr := hook(acc.Email, newSecret, recoveryCode)
		if hookErr != nil {
			f := false
			job.mu.Lock()
			job.Results[idx].VaultSaved = &f
			job.Results[idx].VaultError = hookErr.Error()
			job.UpdatedAt = time.Now()
			job.mu.Unlock()
			job.addLog(acc.Email, "警告：新 2FA 已在外部账号生效，但回写加密库失败: "+hookErr.Error())
			return fmt.Errorf("新 2FA 已在外部账号生效，但回写加密库失败（请立即复制备份上方新密钥）：%w", hookErr)
		}
		if persisted {
			tVal := true
			vaultSaved = &tVal
			job.mu.Lock()
			job.Results[idx].VaultSaved = vaultSaved
			job.Results[idx].VaultError = ""
			job.UpdatedAt = time.Now()
			job.mu.Unlock()
		}
	}
	job.addLog(acc.Email, "GPT 账号 2FA 更换并验证生效，已获取新密钥并同步更新动态验证码")

	if !alsoExtract {
		msg := "新 2FA 密钥已生效，请及时保存"
		if vaultSaved != nil && *vaultSaved {
			msg = "新 2FA 密钥已生效并已自动回写加密库"
		}
		job.setAccountState(idx, "success", "2FA 更换完成", msg, "running", "")
		return nil
	}

	accWithNew2FA := acc
	accWithNew2FA.TOTPSecret = newSecret
	job.addLog(acc.Email, "正在同会话提取 Sub2API / Cockpit Tools 导入配置")
	return m.performOAuthInSession(ctx, s, ep, sess, job, idx, accWithNew2FA, req, true)
}

func (m *codexAutomationManager) driveMFARotation(
	ctx context.Context,
	ep codexAutomationEndpoints,
	sess *cdpSession,
	job *codexJob,
	idx int,
	acc GPTAccountInput,
	oldSecret string,
) (string, string, error) {
	disableClicked := false
	confirmDisableClicked := false
	oldDisabledConfirmed := false
	enableClicked := false
	revealClicked := false
	newSecret := ""
	newCodeSubmitted := false
	humanNotified := false
	oldDisableCodeSent := false
	capturedRecovery := ""
	verifyingFinalState := false
	recheckNonce := ""
	var recheckDeadline time.Time
	loopStartedAt := time.Now()
	lastNavAttemptAt := time.Time{}

	recheckTimeoutErr := func() error {
		if oldDisabledConfirmed {
			return errors.New("旧 2FA 已关闭，但复查安全设置超时未能确认新 2FA 生效（可能未加载新状态），请立即人工核查")
		}
		return errors.New("复查安全设置超时未能确认新 2FA 生效")
	}

	for {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		// Enforce independent 15s recheck deadline at loop top BEFORE EvalJSON or HasHumanChallenge (P0-02).
		evalCtx := ctx
		var evalCancel context.CancelFunc
		if verifyingFinalState {
			if time.Now().After(recheckDeadline) {
				return "", "", recheckTimeoutErr()
			}
			evalCtx, evalCancel = context.WithDeadline(ctx, recheckDeadline)
		}

		var st mfaPageState
		evalErr := sess.EvalJSON(evalCtx, jsInspectMFAPage, &st)
		if evalCancel != nil {
			evalCancel()
		}
		if evalErr != nil {
			if verifyingFinalState && time.Now().After(recheckDeadline) {
				return "", "", recheckTimeoutErr()
			}
			waitDur := 400 * time.Millisecond
			if verifyingFinalState {
				if rem := time.Until(recheckDeadline); rem <= 0 {
					return "", "", recheckTimeoutErr()
				} else if rem < waitDur {
					waitDur = rem
				}
			}
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(waitDur):
				continue
			}
		}

		if st.URL != "" && st.URL != "about:blank" && !isTrustedAutomationURL(st.URL, ep) {
			return "", "", errors.New("安全设置页跳转到非受信来源，已中止 2FA 换绑")
		}

		if st.HasHumanChallenge {
			if verifyingFinalState && time.Now().After(recheckDeadline) {
				return "", "", recheckTimeoutErr()
			}
			if !humanNotified {
				humanNotified = true
				msg := "更换 2FA 过程中出现人机验证，请在下方远程浏览器画面（或浏览器窗口）中手动完成，完成后将自动继续"
				if isBrowserHeadlessForced() {
					msg = "更换 2FA 过程中出现人机验证，请在下方远程浏览器画面中手动点击完成验证，通过后将自动继续"
				}
				job.setAccountState(idx, "waiting_human", "等待人工完成验证", msg, "waiting_human", msg)
				job.addLog(acc.Email, msg)
			}
			waitDur := 1 * time.Second
			if verifyingFinalState {
				if rem := time.Until(recheckDeadline); rem <= 0 {
					return "", "", recheckTimeoutErr()
				} else if rem < waitDur {
					waitDur = rem
				}
			}
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(waitDur):
				continue
			}
		} else if humanNotified {
			humanNotified = false
			job.setAccountState(idx, "running", "继续更换 2FA", "", "running", "")
		}

		// ALWAYS check error alerts FIRST before any success heuristic (P0-02).
		if st.ErrorText != "" {
			sanitized := sanitizeUpstreamMessage(st.ErrorText, acc.Password, oldSecret, newSecret)
			if newCodeSubmitted {
				if oldDisabledConfirmed {
					return "", "", fmt.Errorf("旧 2FA 已关闭，但新 2FA 验证被拒绝（账号当前可能未开启 2FA，请立即人工核查）：%s", sanitized)
				}
				return "", "", fmt.Errorf("新 2FA 验证被拒绝：%s", sanitized)
			}
			if oldDisableCodeSent && !oldDisabledConfirmed {
				return "", "", fmt.Errorf("解绑旧 2FA 失败：%s", sanitized)
			}
		}

		if st.HasEnableButton && !st.HasDisableButton {
			oldDisabledConfirmed = true
		}

		// If we are in post-submission final security verification, require a genuinely NEW loaded document
		// at ChatGPTSecurityURL with explicit Security/MFA context (old document marker gone, not stuck on
		// about:blank / 204 No Content, and never matching unrelated settings Disable buttons) (P0-01/P0-02).
		if verifyingFinalState {
			if time.Now().After(recheckDeadline) {
				return "", "", recheckTimeoutErr()
			}
			freshDoc := st.StaleMarker == "" && st.URL != "" && st.URL != "about:blank" &&
				isTrustedAutomationURL(st.URL, ep) && matchesSecurityEndpoint(st.URL, ep.ChatGPTSecurityURL) &&
				st.ReadyState == "complete"
			if freshDoc {
				if st.IsSecurityPage && st.HasDisableButton && !st.HasEnableButton && !st.HasCodeInput && st.ErrorText == "" {
					return newSecret, capturedRecovery, nil
				}
				if st.IsSecurityPage && st.HasEnableButton && !st.HasDisableButton {
					if oldDisabledConfirmed {
						return "", "", errors.New("旧 2FA 已关闭，但复查安全设置显示新 2FA 未生效（账号当前未开启 2FA），请立即人工核查")
					}
					return "", "", errors.New("复查安全设置显示新 2FA 未生效，未报告成功")
				}
				if !st.IsSecurityPage && st.HasSecurityTab && time.Since(lastNavAttemptAt) > 1500*time.Millisecond {
					lastNavAttemptAt = time.Now()
					_, _ = cdpClickButton(ctx, sess, []string{"账号安全与登录", "账户安全与登录", "安全与登录", "security & login", "security", "安全设置", "安全"}, nil)
				}
			}
			waitDur := 400 * time.Millisecond
			if rem := time.Until(recheckDeadline); rem <= 0 {
				return "", "", recheckTimeoutErr()
			} else if rem < waitDur {
				waitDur = rem
			}
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(waitDur):
				continue
			}
		}

		// Capture candidate new secret whenever revealed.
		if st.SecretCandidate != "" && newSecret == "" {
			if norm, err := NormalizeTOTPSecret(st.SecretCandidate); err == nil && norm != "" && base32TokenRE.MatchString(norm) {
				if oldSecret == "" || norm != oldSecret {
					newSecret = norm
					job.addLog(acc.Email, "已从验证器绑定页面提取到新的 Base32 2FA 密钥")
				}
			}
		}

		// Completion verification after submitting new TOTP (P0-02):
		// NEVER trust the submit response DOM alone (even if a disable/done button is rendered).
		// Always navigate fresh to the Security settings page and independently confirm MFA is enabled.
		if newCodeSubmitted && st.ErrorText == "" && !st.HasCodeInput && !st.HasEnrollModal {
			if st.RecoveryCode != "" && capturedRecovery == "" {
				capturedRecovery = st.RecoveryCode
			}
			if capturedRecovery != "" || (st.HasDisableButton && !st.HasEnableButton) || (st.HasDoneButton && !st.HasEnableButton) {
				if st.HasDoneButton {
					_, _ = cdpClickDialogButton(ctx, sess, []string{"done", "finish", "i have saved", "完成", "已保存"}, []string{`[data-testid="mfa-done-button"]`})
					select {
					case <-ctx.Done():
						return "", "", ctx.Err()
					case <-time.After(600 * time.Millisecond):
					}
				}
				// Force document teardown via about:blank + stale-window marker so neither same-document
				// navigation nor HTTP 204 No Content can ever reuse the stale DOM as proof of MFA enrollment (P0-02).
				recheckNonce, _ = randomHex(8)
				if recheckNonce == "" {
					recheckNonce = "stale"
				}
				if err := sess.EvalJSON(ctx, fmt.Sprintf(`window.__sakura_recheck_stale = %q`, recheckNonce), nil); err != nil {
					return "", "", fmt.Errorf("无法写入旧文档复查标记以确认新 2FA 状态: %w", err)
				}
				if err := sess.Navigate(ctx, "about:blank"); err != nil {
					return "", "", fmt.Errorf("无法重置页面以独立复查新 2FA 状态: %w", err)
				}
				blankReached := false
				blankDeadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(blankDeadline) {
					var curURL string
					if sess.EvalJSON(ctx, `String(window.location.href || '')`, &curURL) == nil && curURL == "about:blank" {
						blankReached = true
						break
					}
					select {
					case <-ctx.Done():
						return "", "", ctx.Err()
					case <-time.After(150 * time.Millisecond):
					}
				}
				if !blankReached {
					return "", "", errors.New("重置至空白页超时，无法确认旧文档已销毁以独立复查新 2FA 状态")
				}
				if err := sess.EvalJSON(ctx, fmt.Sprintf(`window.__sakura_recheck_stale = %q`, recheckNonce), nil); err != nil {
					return "", "", fmt.Errorf("无法在空白页写入复查标记: %w", err)
				}
				verifyingFinalState = true
				recheckDeadline = time.Now().Add(20 * time.Second)
				job.setAccountState(idx, "running", "复查新 2FA 生效状态", "", "running", "")
				navCtx, navCancel := context.WithDeadline(ctx, recheckDeadline)
				navErr := sess.Navigate(navCtx, ep.ChatGPTSecurityURL)
				navCancel()
				if navErr != nil {
					if errors.Is(navErr, context.DeadlineExceeded) || time.Now().After(recheckDeadline) {
						return "", "", recheckTimeoutErr()
					}
					return "", "", fmt.Errorf("无法复查安全设置以确认新 2FA 生效: %w", navErr)
				}
				waitDur := 400 * time.Millisecond
				if rem := time.Until(recheckDeadline); rem <= 0 {
					return "", "", recheckTimeoutErr()
				} else if rem < waitDur {
					waitDur = rem
				}
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(waitDur):
				}
				continue
			}
		}

		// Step 0: If ChatGPT landed on the main page or another Settings tab, open 设置 -> 账号安全与登录.
		if !st.IsSecurityPage && !st.HasDisableButton && !st.HasEnableButton && !st.HasCodeInput && !st.HasEnrollModal && !disableClicked && !enableClicked {
			if st.HasSecurityTab && time.Since(lastNavAttemptAt) > 1500*time.Millisecond {
				lastNavAttemptAt = time.Now()
				job.addLog(acc.Email, "正在切换到「账号安全与登录」设置页")
				_, _ = cdpClickButton(ctx, sess, []string{"账号安全与登录", "账户安全与登录", "安全与登录", "security & login", "security", "安全设置", "安全"}, nil)
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(800 * time.Millisecond):
					continue
				}
			}
			if st.HasSettingsMenuItem && time.Since(lastNavAttemptAt) > 1500*time.Millisecond {
				lastNavAttemptAt = time.Now()
				job.addLog(acc.Email, "正在打开 ChatGPT「设置」")
				_, _ = cdpClickButton(ctx, sess, []string{"设置", "settings"}, nil)
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(800 * time.Millisecond):
					continue
				}
			}
			if st.HasProfileButton && time.Since(loopStartedAt) > 2500*time.Millisecond && time.Since(lastNavAttemptAt) > 2500*time.Millisecond {
				lastNavAttemptAt = time.Now()
				job.addLog(acc.Email, "正在通过左下角账号菜单进入「设置」")
				_, _ = cdpClickButton(ctx, sess, nil, []string{
					`[data-testid="profile-button"]`,
					`[data-testid="accounts-profile-button"]`,
					`button[aria-label*="profile" i]`,
					`button[aria-label*="account" i]`,
					`button[aria-label*="个人资料"]`,
					`button[aria-label*="账号"]`,
					`button[aria-label*="账户"]`,
				})
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(800 * time.Millisecond):
					continue
				}
			}
		}

		// Step A: If old MFA is enabled, toggle Authenticator app switch OFF (or click Disable/Remove) on the same page.
		if st.HasDisableButton && !disableClicked && newSecret == "" && !newCodeSubmitted {
			disableClicked = true
			job.setAccountState(idx, "running", "关闭旧的 Authenticator app 开关", "", "running", "")
			if st.HasMFASwitch && st.MFASwitchOn {
				job.addLog(acc.Email, "检测到 Authenticator app 已开启，正在关闭开关以移除旧验证器")
				_, _ = cdpToggleMFASwitch(ctx, sess, true)
			} else {
				job.addLog(acc.Email, "检测到已开启 2FA，正在当前安全页直接删除旧验证器（不退出页面）")
				_, _ = cdpClickButton(ctx, sess, []string{"delete", "remove", "turn off", "disable", "删除两步验证", "删除验证器", "移除验证器", "关闭两步验证", "删除", "移除", "关闭", "停用", "解绑"}, []string{`[data-testid="mfa-disable-button"]`})
			}
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(800 * time.Millisecond):
				continue
			}
		}

		// Confirm "移除验证器应用" modal (and fill old TOTP only if prompted).
		if disableClicked && !enableClicked && newSecret == "" {
			if st.HasCodeInput && oldSecret != "" && !oldDisableCodeSent {
				code, err := job.nextTOTPCode(ctx, oldSecret)
				if err != nil {
					return "", "", fmt.Errorf("生成旧 2FA 验证码失败: %w", err)
				}
				oldDisableCodeSent = true
				_, _ = cdpFillMFACodeInput(ctx, sess, code)
				job.addLog(acc.Email, "已填写新时间窗的旧 2FA 验证码以确认移除")
			}
			if st.HasConfirmDisable && !confirmDisableClicked {
				confirmDisableClicked = true
				job.addLog(acc.Email, "确认移除旧验证器应用")
				_, _ = cdpClickDialogButton(ctx, sess, []string{"confirm delete", "yes, delete", "yes, remove", "confirm disable", "yes, turn off", "remove authenticator", "确认移除", "确认删除", "确认关闭", "确认停用", "移除", "删除", "remove", "delete", "confirm", "确认"}, []string{`[data-testid="mfa-confirm-disable"]`, `button[type="submit"]`})
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(900 * time.Millisecond):
					continue
				}
			}
		}

		// Step B: Immediately turn Authenticator app switch back ON (or click Enable/Add) on the SAME page without leaving.
		if st.HasEnableButton && !enableClicked && newSecret == "" && !st.HasConfirmDisable {
			enableClicked = true
			oldDisabledConfirmed = true
			job.setAccountState(idx, "running", "立即重新开启新 2FA", "", "running", "")
			if st.HasMFASwitch && !st.MFASwitchOn {
				job.addLog(acc.Email, "旧验证器已移除，正在当前页立即重新打开 Authenticator app 开关")
				_, _ = cdpToggleMFASwitch(ctx, sess, false)
			} else {
				job.addLog(acc.Email, "旧 2FA 已删除，正在当前页立即重新添加新 2FA 验证器")
				_, _ = cdpClickButton(ctx, sess, []string{"add authenticator", "set up authenticator", "enable", "turn on", "set up", "add", "configure", "添加验证器", "重新添加", "开启两步验证", "设置两步验证", "添加", "开启", "启用", "设置"}, []string{`[data-testid="mfa-enable-button"]`})
			}
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(800 * time.Millisecond):
				continue
			}
		}

		// Step C: Only if the page defaulted to QR code without showing the manual Base32 key, switch to manual key.
		if st.HasRevealSecretBtn && newSecret == "" && !revealClicked {
			revealClicked = true
			job.addLog(acc.Email, "选择手动获取 2FA 密钥（跳过二维码），读取新 Base32 Seed")
			_, _ = cdpClickDialogButton(ctx, sess, []string{"trouble scanning", "can't scan", "enter code manually", "enter key manually", "enter setup key", "use setup key", "show key", "无法扫描", "无法扫码", "手动输入", "手动设置", "改用密钥", "获取密钥", "显示密钥", "查看密钥", "使用密钥"}, []string{`[data-testid="mfa-reveal-secret"]`})
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(700 * time.Millisecond):
				continue
			}
		}

		// Step D: Once new secret is captured and verification input is visible, generate 6-digit TOTP and click 继续 / Verify.
		if newSecret != "" && st.HasCodeInput && !newCodeSubmitted {
			job.setAccountState(idx, "running", "填入新 6 位验证码并继续", "", "running", "")
			code, err := job.nextTOTPCode(ctx, newSecret)
			if err != nil {
				return "", "", fmt.Errorf("生成新 2FA 验证码失败: %w", err)
			}
			ok, err := cdpFillMFACodeInput(ctx, sess, code)
			if err == nil && ok {
				newCodeSubmitted = true
				job.addLog(acc.Email, "已用新 2FA 密钥生成 6 位验证码并点击继续提交")
				_, _ = cdpClickDialogButton(ctx, sess, []string{"继续", "verify", "continue", "enable", "confirm", "submit", "验证", "确认", "绑定"}, []string{`button[type="submit"]`})
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(900 * time.Millisecond):
					continue
				}
			}
		}

		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(450 * time.Millisecond):
		}
	}
}
