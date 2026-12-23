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
	CallbackPort       int           // 1455 by default; 0 picks an ephemeral port in tests
	SMSPollInterval    time.Duration // 5s by default; shorter in tests
	SMSCodeWaitTimeout time.Duration // 60s by default; shorter in tests
}

func defaultCodexAutomationEndpoints() codexAutomationEndpoints {
	return codexAutomationEndpoints{
		AuthorizeURL:       codexAuthorizeURL,
		TokenURL:           codexTokenURL,
		ChatGPTLoginURL:    "https://chatgpt.com/auth/login",
		ChatGPTSecurityURL: "https://chatgpt.com/settings/security",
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
	SMSEnabled       bool              `json:"sms_enabled"`
	SMSAPIKey        string            `json:"sms_api_key"`
	SMSCountry       string            `json:"sms_country"`
	SMSBaseURL       string            `json:"sms_base_url"`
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
		if req.Mode == "rotate_2fa" || req.Mode == "rotate_and_extract" {
			timeout = 15 * time.Minute
		} else {
			timeout = 6 * time.Minute
		}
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
			err = m.runExtractAndRotateSingle(accCtx, s, ep, job, i, acc, req)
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
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, `<!doctype html><html><body style="font-family:sans-serif;padding:24px"><h2>Sakura Gateway: 授权回调已捕获</h2><p>可以关闭此页面，系统正在自动完成配置生成。</p></body></html>`)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case cbCh <- full:
		default:
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	return &localCallbackListener{server: srv, port: actualPort, callback: cbCh}, nil
}

func (l *localCallbackListener) Close() {
	if l == nil || l.server == nil {
		return
	}
	// Close immediately without waiting 2s for browser keep-alive sockets to drain.
	_ = l.server.Close()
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
	liveReq := job.liveReq
	includeSensitive := liveReq.IncludeSensitive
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
		_ = sess.Navigate(ctx, "about:blank")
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

		newSecret, recoveryCode, err := m.driveMFARotation(ctx, s, ep, sess, job, idx, acc, liveReq, oldSecret)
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
		job.Results[idx].Step = "已确认 2FA 开启"
		if vaultSaved != nil && *vaultSaved {
			job.Results[idx].Message = "已确认 2FA 开启并同步至加密库，请用户手动关闭页面"
		} else {
			job.Results[idx].Message = "已确认 2FA 开启，请用户手动关闭页面"
		}
		job.Status = "completed"
		job.mu.Unlock()
		job.addLog(acc.Email, "已确认 2FA 开启，请用户手动关闭页面")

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

	callbackURL, err := m.driveOAuthLoginUntilCallback(ctx, s, ep, sess, listener, job, idx, acc, req, redirectURI)
	if err != nil {
		return err
	}

	code, err := extractOAuthCodeForRedirect(callbackURL, state, redirectURI)
	if err != nil {
		return fmt.Errorf("OAuth 回调参数校验失败: %w", err)
	}

	// Wait until the browser tab actually navigates to and renders the callback/error page
	// before closing the window (so visible windows don't vanish before the final page appears).
	if !reuseExistingLogin && !(req.KeepSession && len(job.Results) == 1) {
		waitCtx, waitCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		for waitCtx.Err() == nil {
			var navState struct {
				URL        string `json:"url"`
				ReadyState string `json:"readyState"`
			}
			if evalErr := sess.EvalJSON(waitCtx, `({ url: String(window.location.href || ''), readyState: String(document.readyState || '') })`, &navState); evalErr == nil {
				low := strings.ToLower(navState.URL)
				landed := strings.Contains(low, "/auth/callback") || strings.HasPrefix(low, "chrome-error://") || strings.HasPrefix(low, "edge-error://")
				if landed && navState.ReadyState != "loading" {
					break
				}
			}
			select {
			case <-waitCtx.Done():
			case <-time.After(60 * time.Millisecond):
			}
		}
		waitCancel()
		if !sess.headless {
			select {
			case <-ctx.Done():
			case <-time.After(280 * time.Millisecond):
			}
		}
		if listener != nil {
			listener.Close()
		}
		job.clearActiveSession(sess)
		sess.Close()
	} else if listener != nil {
		listener.Close()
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
			var boundProxyID *int64
			var boundProxyName string
			tx, txErr := s.store.pool.Begin(ctx)
			if txErr == nil {
				// Use replaceCredential=false so auto-import never silently overwrites shared credentials in other groups (P1-06).
				txErr = s.store.attachSubscriptionAccount(ctx, tx, targetPoolID, codexProtocol, cred, false)
				if txErr == nil {
					var accID int64
					if scanErr := tx.QueryRow(ctx, `SELECT id FROM subscription_accounts WHERE provider=$1 AND identity=$2`, codexProtocol, cred.identity(codexProtocol)).Scan(&accID); scanErr == nil && accID > 0 {
						if pid, pname, pErr := s.store.resolveOrCreateOutboundProxyForOAuth(ctx, tx, req.ProxyID, req.Proxy); pErr == nil {
							boundProxyID = pid
							boundProxyName = pname
							if pid != nil && *pid > 0 {
								_, _ = tx.Exec(ctx, `UPDATE subscription_accounts SET proxy_id=$2, updated_at=now() WHERE id=$1`, accID, *pid)
							} else {
								_, _ = tx.Exec(ctx, `UPDATE subscription_accounts SET proxy_id=NULL, updated_at=now() WHERE id=$1`, accID)
							}
						}
					}
					_ = s.store.syncGroupChannelsFromAccounts(ctx, tx, targetPoolID)
				}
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
				if boundProxyID != nil && *boundProxyID > 0 {
					job.addLog(acc.Email, fmt.Sprintf("已自动添加到 Sakura 网关 Codex 分组 #%d，并默认绑定授权节点「%s」(#%d)", targetPoolID, boundProxyName, *boundProxyID))
				} else {
					job.addLog(acc.Email, fmt.Sprintf("已自动添加到 Sakura 网关 Codex 分组 #%d（默认直连模式）", targetPoolID))
				}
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
	ReadyState          string `json:"readyState"`
	EmailHydrated       bool   `json:"emailHydrated"`
	HasHumanChallenge   bool   `json:"hasHumanChallenge"`
	HasEmail            bool   `json:"hasEmail"`
	HasPassword         bool   `json:"hasPassword"`
	HasPhone            bool   `json:"hasPhone"`
	HasPhoneTrigger     bool   `json:"hasPhoneTrigger"`
	HasCode             bool   `json:"hasCode"`
	IsTOTP              bool   `json:"isTotp"`
	IsSMSCode           bool   `json:"isSmsCode"`
	IsEmailCode         bool   `json:"isEmailCode"`
	HasSwitchToPassword bool   `json:"hasSwitchToPassword"`
	HasSwitchToCode     bool   `json:"hasSwitchToCode"`
	HasConsent          bool   `json:"hasConsent"`
	HasLoginButton      bool   `json:"hasLoginButton"`
	IsFormSubmitting    bool   `json:"isFormSubmitting"`
	IsChatGPTReady      bool   `json:"isChatgptReady"`
	ErrorText           string `json:"errorText"`
}

const jsInspectAuthPage = `(() => {
  const isVisible = el => {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity || '1') < 0.05) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  const isVisibleChallenge = el => {
    if (!isVisible(el)) return false;
    const rect = el.getBoundingClientRect();
    // Ignore tiny 1x1 / hidden / offscreen background telemetry Turnstile iframes so login does not stall 5-6s.
    if (rect.width < 40 || rect.height < 24) return false;
    const vw = window.innerWidth || document.documentElement.clientWidth || 1280;
    const vh = window.innerHeight || document.documentElement.clientHeight || 900;
    if (rect.right <= 0 || rect.bottom <= 0 || rect.left >= vw || rect.top >= vh) return false;
    let cur = el.parentElement;
    while (cur && cur !== document.body && cur !== document.documentElement) {
      const pst = window.getComputedStyle(cur);
      if (pst && (pst.display === 'none' || pst.visibility === 'hidden' || parseFloat(pst.opacity || '1') < 0.05)) {
        return false;
      }
      if (pst && (pst.overflow === 'hidden' || pst.overflowY === 'hidden' || pst.overflow === 'clip')) {
        const pr = cur.getBoundingClientRect();
        if (pr.width < 40 || pr.height < 24) return false;
      }
      cur = cur.parentElement;
    }
    return true;
  };
  const qVis = sel => Array.from(document.querySelectorAll(sel)).find(isVisible) || null;
  const qEdit = sel => Array.from(document.querySelectorAll(sel)).find(el => isVisible(el) && !el.disabled && !el.readOnly) || null;
  const qVisChallenge = sel => Array.from(document.querySelectorAll(sel)).find(isVisibleChallenge) || null;
  const bodyText = (document.body ? document.body.innerText : '') || '';
  const lower = bodyText.toLowerCase();
  const url = String(window.location.href || '');
  const lowerUrl = url.toLowerCase();
  const lowerPath = String(window.location.pathname || '').toLowerCase();
  const title = String(document.title || '');
  const lowerTitle = title.toLowerCase();

  const anyEmailEl = qVis('input[name="email"], input[type="email"], input[name="username"], input[autocomplete="username"], input[autocomplete="email"], input#email-input, input[placeholder*="电子邮箱"], input[placeholder*="邮箱"], input[placeholder*="email" i], input[aria-label*="电子邮箱"], input[aria-label*="email" i]');
  const anyPasswordEl = qVis('input[type="password"], input[name="password"], input[autocomplete="current-password"]');
  const anyPhoneEl = qVis('input[type="tel"], input[name="phone"], input[name="phoneNumber"], input[name="phone_number"], input[autocomplete="tel"], input[autocomplete="tel-national"], input[id*="phone" i], input[aria-label*="phone" i], input[aria-label*="手机" i], input[placeholder*="phone" i], input[placeholder*="手机" i]');
  const anyCodeEl = qVis('input[name="code"], input[autocomplete="one-time-code"], input[inputmode="numeric"], input[id*="code" i], input[id*="otp" i], input[aria-label*="code" i], input[aria-label*="验证" i], input[data-testid*="code" i], input[data-testid*="otp" i]');

  const emailEl = (anyEmailEl && !anyEmailEl.disabled && !anyEmailEl.readOnly) ? anyEmailEl : null;
  const passwordEl = (anyPasswordEl && !anyPasswordEl.disabled && !anyPasswordEl.readOnly) ? anyPasswordEl : null;
  const phoneEl = (anyPhoneEl && !anyPhoneEl.disabled && !anyPhoneEl.readOnly) ? anyPhoneEl : null;
  const codeEl = (anyCodeEl && !anyCodeEl.disabled && !anyCodeEl.readOnly) ? anyCodeEl : null;
  const hasAnyAuthForm = Boolean(anyEmailEl || anyPasswordEl || anyPhoneEl || anyCodeEl);

  const visibleChallengeEl = qVisChallenge('iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile"], iframe[src*="arkoselabs"], iframe[src*="recaptcha"], iframe[src*="hcaptcha"], #challenge-running, #cf-turnstile');
  const hasHumanChallenge = Boolean(
    visibleChallengeEl ||
    lowerTitle.includes('just a moment') ||
    lower.includes('verify you are human') ||
    lower.includes('checking your browser') ||
    bodyText.includes('请确认您是真人') ||
    bodyText.includes('验证您是真人')
  );

  const hasPhone = Boolean(phoneEl) && !emailEl && !passwordEl;

  // Match route keywords against pathname ONLY (never raw query string, whose random auth_page
  // tokens can accidentally contain "mfa", "sms", etc.) and prioritize explicit email-verification.
  const isEmailCode = Boolean(codeEl) && (
    lowerPath.includes('email-verification') ||
    lowerPath.includes('email_verification') ||
    lower.includes('check your inbox') ||
    lower.includes('resend email') ||
    bodyText.includes('检查你的收件箱') ||
    bodyText.includes('收件箱') ||
    bodyText.includes('重新发送电子邮件') ||
    bodyText.includes('发送的验证码') ||
    bodyText.includes('邮箱验证码')
  );

  const isSmsCode = Boolean(codeEl) && !isEmailCode && (
    lowerPath.includes('phone') ||
    lowerPath.includes('sms') ||
    lower.includes('text message') ||
    lower.includes('via sms') ||
    lower.includes('sent a code to +') ||
    lower.includes('enter the code we sent to +') ||
    lower.includes('sms code') ||
    lower.includes('phone verification') ||
    bodyText.includes('短信') ||
    bodyText.includes('手机验证码') ||
    bodyText.includes('发送至 +') ||
    bodyText.includes('发送到 +')
  );

  const isTotp = Boolean(codeEl) && !isEmailCode && !isSmsCode && (
    lowerPath.includes('mfa') ||
    lowerPath.includes('totp') ||
    lowerPath.includes('two-factor') ||
    (lowerPath.includes('challenge') && !lowerPath.includes('email') && !lowerPath.includes('phone') && !lowerPath.includes('sms')) ||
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

  const hasPhoneTrigger = !hasAnyAuthForm && (
    lowerPath.includes('phone') ||
    lower.includes('verify your phone') ||
    lower.includes('add a phone number') ||
    lower.includes('phone number verification') ||
    bodyText.includes('验证您的手机') ||
    bodyText.includes('绑定手机号') ||
    bodyText.includes('手机验证')
  ) && buttons.some(b => {
    const raw = btnText(b);
    const t = raw.toLowerCase();
    return t.includes('sms') || t.includes('phone') || t.includes('verify') || t === 'continue' || raw.includes('短信') || raw.includes('手机') || raw.includes('验证') || raw.includes('继续');
  });

  const isAuthErrorPage = lowerTitle.includes('authentication error') || lower.includes('authentication error') || lower.includes('copy diagnostics');

  // Detect when a primary form submit button is actively showing a loading spinner or disabled submitting state.
  // Match both explicit button[type="submit"] AND implicit submit buttons inside <form> (HTML default type is "submit").
  const submitButtons = Array.from(document.querySelectorAll('form button, button[type="submit"], input[type="submit"]')).filter(b => {
    if (!isVisible(b)) return false;
    const t = String(b.type || b.getAttribute('type') || '').toLowerCase();
    return t === 'submit';
  });
  const isFormSubmitting = hasAnyAuthForm && submitButtons.some(b => {
    const busy = String(b.getAttribute('aria-busy') || '').toLowerCase() === 'true' ||
      String(b.getAttribute('data-loading') || '').toLowerCase() === 'true' ||
      String(b.getAttribute('data-state') || '').toLowerCase() === 'loading';
    const hasSpinnerChild = Boolean(b.querySelector('svg[class*="spin" i], svg[class*="animate" i], [role="progressbar"], [class*="spinner" i], [class*="loading" i]'));
    const emptySpinner = btnText(b) === '' && (b.disabled || String(b.getAttribute('aria-disabled') || '').toLowerCase() === 'true' || Boolean(b.querySelector('svg, [role="progressbar"], [class*="spin" i], [class*="load" i]')));
    return busy || hasSpinnerChild || emptySpinner;
  });

  const hasLoginButton = !hasAnyAuthForm && buttons.some(b => {
    const tid = String(b.getAttribute('data-testid') || '').toLowerCase();
    if (tid === 'login-button' || tid === 'auth-login-button') return true;
    const raw = btnText(b);
    const t = raw.toLowerCase();
    return t === 'log in' || t === 'sign in' || t === 'log in or sign up' ||
      t === 'sign in with chatgpt' || t === 'log in to chatgpt' || t === 'continue with email' ||
      raw === '登录' || raw === '立即登录' || raw === '继续登录' || raw === '登录或注册' || raw === '使用 ChatGPT 登录';
  });

  const isLoginStepPage =
    lowerPath.includes('/log-in') ||
    lowerPath.includes('/login') ||
    lowerPath.includes('/email-verification') ||
    bodyText.includes('欢迎回来') ||
    bodyText.includes('输入密码') ||
    bodyText.includes('检查你的收件箱');
  const socialBtnRe = /\b(google|apple|microsoft|facebook|github|phone)\b|谷歌|苹果|微软|手机/i;
  const hasConsent = !isAuthErrorPage && !isLoginStepPage && !hasLoginButton && !hasAnyAuthForm && !hasPhoneTrigger && (
    lowerPath.includes('consent') ||
    lowerPath.includes('authorize') ||
    lowerPath.includes('workspace') ||
    lower.includes('codex') ||
    lower.includes('authorize') ||
    lower.includes('select a workspace') ||
    bodyText.includes('授权') ||
    bodyText.includes('选择工作区')
  ) && buttons.some(b => {
    const raw = btnText(b);
    const t = raw.toLowerCase();
    if (!raw || socialBtnRe.test(raw)) return false;
    return t === 'continue' || t === 'allow' || t === 'authorize' || t.includes('continue') || t.includes('codex') || raw.includes('继续') || raw.includes('允许') || raw.includes('授权');
  });

  const hasComposerOrNav = Boolean(
    document.querySelector('[data-testid="profile-button"], [data-testid="accounts-profile-button"], [data-testid*="profile" i], [data-testid="create-new-chat-button"], #prompt-textarea, .ProseMirror[contenteditable="true"], [data-testid="settings-security-panel"], [data-sakura-chatgpt-ready="1"]')
  );
  const hasLoggedInWorkspaceText = Boolean(document.querySelector('nav')) && (
    bodyText.includes('新聊天') || bodyText.includes('询问 ChatGPT') || bodyText.includes('升级订阅') ||
    lower.includes('new chat') || lower.includes('upgrade plan') || lower.includes('ask anything')
  );
  const isChatgptReady = !hasAnyAuthForm && !hasHumanChallenge && (
    (lowerUrl.includes('chatgpt.com') || lowerUrl.includes('/mock/chatgpt')) &&
    !lowerUrl.includes('/auth/login') &&
    !lowerUrl.includes('auth.openai.com') &&
    !lowerUrl.includes('auth0.openai.com') &&
    !hasLoginButton &&
    (
      hasComposerOrNav ||
      hasLoggedInWorkspaceText ||
      ((lowerUrl.includes('#settings') || lowerUrl.includes('/settings')) && Boolean(document.querySelector('[role="switch"], [role="tablist"], [role="dialog"]')))
    )
  );

  let errorText = '';
  const errNodes = Array.from(document.querySelectorAll('[role="alert"], [data-error="true"], .error-message, [class*="error" i]')).filter(isVisible);
  for (const node of errNodes) {
    const t = (node.innerText || '').trim();
    const tl = t.toLowerCase();
    if (t && t.length < 240 && !tl.includes('cookie') && tl !== 'diagnostics' && !tl.startsWith('diagnostics\n') && tl !== 'diagnostics copy diagnostics') {
      errorText = t;
      break;
    }
  }
  if (isAuthErrorPage && (!errorText || errorText.toLowerCase().includes('copy diagnostics'))) {
    const mainEl = document.querySelector('main') || document.body;
    const rawMain = (mainEl && mainEl.innerText ? mainEl.innerText : bodyText || '').replace(/\s+/g, ' ').trim();
    const cleaned = rawMain.replace(/copy diagnostics/ig, '').replace(/diagnostics\s*$/ig, '').trim();
    if (cleaned) {
      errorText = cleaned.slice(0, 320);
    }
  }

  const isReactSSRApp = Boolean(
    window.__remixContext || window.__reactRouterContext || window.__NEXT_DATA__ ||
    document.querySelector('script[src*="oaistatic"], script[src*="openai"], [data-reactroot]')
  );
  const emailHydrated = !emailEl || !isReactSSRApp || Object.keys(emailEl).some(k => k.startsWith('__reactProps$') || k.startsWith('__reactFiber$'));

  return {
    url,
    title,
    readyState: String(document.readyState || ''),
    emailHydrated,
    hasHumanChallenge,
    hasEmail: Boolean(emailEl),
    hasPassword: Boolean(passwordEl),
    hasPhone,
    hasPhoneTrigger,
    hasCode: Boolean(codeEl),
    isTotp,
    isSmsCode,
    isEmailCode,
    hasSwitchToPassword,
    hasSwitchToCode,
    hasConsent,
    hasLoginButton,
    isFormSubmitting,
    isChatgptReady,
    errorText
  };
})()`

func cdpFillInput(ctx context.Context, sess *cdpSession, selectors []string, value string) (bool, error) {
	selJSON, _ := json.Marshal(selectors)
	valJSON, _ := json.Marshal(value)
	focusJS := fmt.Sprintf(`(() => {
		const isVisibleEditable = el => {
			if (!el || el.disabled || el.readOnly) return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden') return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		const selectors = %s;
		const want = %s;
		for (const sel of selectors) {
			const el = Array.from(document.querySelectorAll(sel)).find(isVisibleEditable);
			if (el) {
				if (el.value === want) {
					return 'same';
				}
				el.focus();
				if (el.value !== '') {
					if (typeof el.select === 'function') el.select();
					const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
					if (setter) setter.call(el, '');
					else el.value = '';
					el.dispatchEvent(new Event('input', { bubbles: true }));
				}
				return 'ready';
			}
		}
		return 'missing';
	})()`, string(selJSON), string(valJSON))
	var state string
	if err := sess.EvalJSON(ctx, focusJS, &state); err != nil || state == "missing" || state == "" {
		return false, err
	}
	if state == "same" {
		return true, nil
	}
	if err := sess.InsertText(ctx, value); err != nil {
		return false, err
	}
	syncAfterInsertJS := fmt.Sprintf(`(() => {
		const want = %s;
		const el = document.activeElement;
		if (!el) return;
		if (el.value !== want) {
			const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
			if (setter) setter.call(el, want);
			else el.value = want;
		}
		try {
			if (el._valueTracker && typeof el._valueTracker.setValue === 'function') {
				el._valueTracker.setValue('');
			}
		} catch (_) {}
		el.dispatchEvent(new Event('input', { bubbles: true }));
		el.dispatchEvent(new Event('change', { bubbles: true }));
	})()`, string(valJSON))
	_ = sess.EvalJSON(ctx, syncAfterInsertJS, nil)
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-time.After(80 * time.Millisecond):
	}
	return true, nil
}

// cdpSyncInputValue ensures React/SPA controlled inputs have received the current DOM value
// without clearing or re-selecting visible text (no flicker). If React hydration wiped the
// DOM value back to empty, it transparently falls back to cdpFillInput.
func cdpSyncInputValue(ctx context.Context, sess *cdpSession, selectors []string, value string) (bool, error) {
	selJSON, _ := json.Marshal(selectors)
	valJSON, _ := json.Marshal(value)
	syncJS := fmt.Sprintf(`(() => {
		const isVisibleEditable = el => {
			if (!el || el.disabled || el.readOnly) return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden') return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		const selectors = %s;
		const want = %s;
		for (const sel of selectors) {
			const el = Array.from(document.querySelectorAll(sel)).find(isVisibleEditable);
			if (el) {
				if (el.value !== want) return 'mismatch';
				try {
					if (el._valueTracker && typeof el._valueTracker.setValue === 'function') {
						el._valueTracker.setValue('');
					}
				} catch (_) {}
				el.dispatchEvent(new Event('input', { bubbles: true }));
				el.dispatchEvent(new Event('change', { bubbles: true }));
				return 'synced';
			}
		}
		return 'missing';
	})()`, string(selJSON), string(valJSON))
	var state string
	if err := sess.EvalJSON(ctx, syncJS, &state); err != nil {
		return false, err
	}
	switch state {
	case "synced":
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(40 * time.Millisecond):
		}
		return true, nil
	case "mismatch":
		return cdpFillInput(ctx, sess, selectors, value)
	default:
		return false, nil
	}
}

func cdpClickButton(ctx context.Context, sess *cdpSession, textMatches []string, cssSelectors []string) (bool, error) {
	textsJSON, _ := json.Marshal(textMatches)
	cssJSON, _ := json.Marshal(cssSelectors)
	js := fmt.Sprintf(`(() => {
		const isVisible = el => {
			if (!el || el.disabled ||
				String(el.getAttribute('aria-disabled') || '').toLowerCase() === 'true' ||
				String(el.getAttribute('aria-busy') || '').toLowerCase() === 'true' ||
				String(el.getAttribute('data-loading') || '').toLowerCase() === 'true') return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden' || st.pointerEvents === 'none' || parseFloat(st.opacity || '1') < 0.25) return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		const texts = %s.map(s => s.toLowerCase());
		const selectors = %s;
		const socialRe = /\b(google|apple|microsoft|facebook|github|phone)\b|谷歌|苹果|微软|手机号/i;
		const wantsSocial = texts.some(t => socialRe.test(t));
		const activeForm = document.activeElement && typeof document.activeElement.closest === 'function' ? document.activeElement.closest('form') : null;
		const allCandidates = Array.from(document.querySelectorAll('button, input[type="submit"], [role="button"], [role="menuitem"], [role="tab"], a')).filter(isVisible);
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
		// Skip empty spinner-only submit buttons (loading state with no label text yet).
		if (!chosen) {
			for (const sel of selectors) {
				const matched = sortByForm(Array.from(document.querySelectorAll(sel)).filter(el => isVisible(el) && !isExcluded(el) && textOf(el) !== ''));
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
		if (!chosen) return { ok: false, x: 0, y: 0 };
		const vw = window.innerWidth || 1280;
		const vh = window.innerHeight || 900;
		let r = chosen.getBoundingClientRect();
		const alreadyInView = r.width > 0 && r.height > 0 && r.top >= 8 && r.left >= 0 && r.bottom <= vh - 8 && r.right <= vw;
		if (!alreadyInView) {
			chosen.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
			r = chosen.getBoundingClientRect();
		}
		const cx = r.left + r.width / 2;
		const cy = r.top + r.height / 2;
		const inVp = r.width > 0 && r.height > 0 && cx >= 0 && cy >= 0 && cx <= vw && cy <= vh;
		const hit = inVp ? document.elementFromPoint(cx, cy) : null;
		const hitSelf = Boolean(hit && (hit === chosen || chosen.contains(hit) || hit.contains(chosen)));
		if (!inVp || !hitSelf) {
			if (typeof chosen.focus === 'function') chosen.focus();
			chosen.click();
			return { ok: true, usedJS: true, x: 0, y: 0 };
		}
		return { ok: true, usedJS: false, x: cx, y: cy };
	})()`, string(textsJSON), string(cssJSON))
	var res struct {
		OK     bool    `json:"ok"`
		UsedJS bool    `json:"usedJS"`
		X      float64 `json:"x"`
		Y      float64 `json:"y"`
	}
	err := sess.EvalJSON(ctx, js, &res)
	if err != nil || !res.OK {
		return false, err
	}
	if !res.UsedJS {
		if clickErr := sess.DispatchMouseClick(ctx, res.X, res.Y); clickErr != nil {
			return false, clickErr
		}
	}
	return true, nil
}

func sanitizeLogURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func cdpFillPhoneNumber(ctx context.Context, sess *cdpSession, rawPhone string) (bool, error) {
	e164, national10, ok := normalizeUSPhone(rawPhone)
	if !ok {
		return false, errors.New("接码平台返回的手机号格式无效")
	}
	var prep struct {
		HasSeparateUSPrefix bool `json:"hasSeparateUSPrefix"`
		NeedComboboxClick   bool `json:"needComboboxClick"`
	}
	_ = sess.EvalJSON(ctx, `(() => {
		const isVisible = el => {
			if (!el) return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden') return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		let hasUS = false;
		let needCombo = false;
		for (const sel of Array.from(document.querySelectorAll('select')).filter(isVisible)) {
			const opts = Array.from(sel.options || []);
			const usOpt = opts.find(o => {
				const v = String(o.value || '').toUpperCase();
				const t = String(o.text || '').toLowerCase();
				return v === 'US' || v === '+1' || v === '1' || t.includes('united states') || t.includes('(+1)') || t.includes('美国');
			});
			if (usOpt) {
				sel.value = usOpt.value;
				sel.dispatchEvent(new Event('input', { bubbles: true }));
				sel.dispatchEvent(new Event('change', { bubbles: true }));
				hasUS = true;
				break;
			}
		}
		if (!hasUS) {
			const countryTriggers = Array.from(document.querySelectorAll('[role="combobox"], button[aria-haspopup="listbox"], button[aria-label*="country" i], button[aria-label*="国家" i], [data-testid*="country" i]')).filter(isVisible);
			for (const btn of countryTriggers) {
				const txt = (btn.innerText || btn.getAttribute('aria-label') || '').toLowerCase();
				if (txt.includes('+1') || txt.includes('united states') || txt.includes('美国') || /\bus\b/.test(txt)) {
					hasUS = true;
					break;
				}
				if (/\+\d{1,3}/.test(txt) || txt.includes('country') || txt.includes('国家')) {
					btn.click();
					needCombo = true;
					break;
				}
			}
		}
		if (!hasUS) {
			const phoneEl = Array.from(document.querySelectorAll('input[type="tel"], input[name*="phone" i], input[autocomplete*="tel"], input[id*="phone" i], input[aria-label*="phone" i], input[aria-label*="手机" i]')).find(isVisible);
			if (phoneEl && phoneEl.parentElement) {
				const siblingText = (phoneEl.parentElement.innerText || '').trim();
				if (/(^|\s)\+1(\s|$)/.test(siblingText)) {
					hasUS = true;
				}
			}
		}
		return { hasSeparateUSPrefix: hasUS, needComboboxClick: needCombo };
	})()`, &prep)

	if prep.NeedComboboxClick {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
		var picked bool
		_ = sess.EvalJSON(ctx, `(() => {
			const isVisible = el => {
				if (!el) return false;
				const st = window.getComputedStyle(el);
				if (!st || st.display === 'none' || st.visibility === 'hidden') return false;
				const r = el.getBoundingClientRect();
				return r.width > 0 && r.height > 0;
			};
			const items = Array.from(document.querySelectorAll('[role="option"], li, button')).filter(isVisible);
			const us = items.find(el => {
				const t = (el.innerText || '').toLowerCase();
				return t.includes('united states') || t.includes('美国') || (t.includes('+1') && !t.includes('+1-'));
			});
			if (us) {
				us.click();
				return true;
			}
			return false;
		})()`, &picked)
		if picked {
			prep.HasSeparateUSPrefix = true
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}

	toType := e164
	if prep.HasSeparateUSPrefix && len(national10) == 10 {
		toType = national10
	}
	return cdpFillInput(ctx, sess, []string{
		`input[type="tel"]`,
		`input[name="phone"]`,
		`input[name="phoneNumber"]`,
		`input[name="phone_number"]`,
		`input[autocomplete="tel-national"]`,
		`input[autocomplete="tel"]`,
		`input[id*="phone" i]`,
		`input[aria-label*="phone" i]`,
		`input[aria-label*="手机" i]`,
		`input[placeholder*="phone" i]`,
		`input[placeholder*="手机" i]`,
	}, toType)
}

func cdpFillOTPCode(ctx context.Context, sess *cdpSession, code string) (bool, error) {
	var multiCount int
	_ = sess.EvalJSON(ctx, `(() => {
		const isVisible = el => {
			if (!el) return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden') return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		const boxes = Array.from(document.querySelectorAll('input[maxlength="1"]')).filter(isVisible);
		return boxes.length;
	})()`, &multiCount)
	if multiCount >= len(code) && len(code) >= 4 {
		codeJSON, _ := json.Marshal(code)
		var filled bool
		err := sess.EvalJSON(ctx, fmt.Sprintf(`(() => {
			const isVisible = el => {
				if (!el) return false;
				const st = window.getComputedStyle(el);
				if (!st || st.display === 'none' || st.visibility === 'hidden') return false;
				const r = el.getBoundingClientRect();
				return r.width > 0 && r.height > 0;
			};
			const boxes = Array.from(document.querySelectorAll('input[maxlength="1"]')).filter(isVisible);
			const code = %s;
			if (boxes.length < code.length) return false;
			const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
			for (let i = 0; i < code.length; i++) {
				const el = boxes[i];
				el.focus();
				if (setter) setter.call(el, code[i]);
				else el.value = code[i];
				el.dispatchEvent(new Event('input', { bubbles: true }));
				el.dispatchEvent(new Event('change', { bubbles: true }));
			}
			return true;
		})()`, string(codeJSON)), &filled)
		if err == nil && filled {
			return true, nil
		}
	}
	return cdpFillInput(ctx, sess, []string{
		`input[name="code"]`, `input[autocomplete="one-time-code"]`, `input[inputmode="numeric"]`,
		`input[id*="code" i]`, `input[id*="otp" i]`, `input[aria-label*="code" i]`, `input[aria-label*="验证" i]`,
		`input[data-testid*="code" i]`, `input[data-testid*="otp" i]`,
	}, code)
}

func isPhoneRejectionError(errText string) bool {
	if strings.TrimSpace(errText) == "" {
		return false
	}
	low := strings.ToLower(errText)
	for _, kw := range []string{
		"phone number", "maximum number of accounts", "already linked", "unsupported",
		"different number", "invalid number", "invalid phone", "not supported", "voip",
		"手机号", "号码", "已达上限", "已被使用", "不支持", "无效", "换一个",
	} {
		if strings.Contains(low, kw) || strings.Contains(errText, kw) {
			return true
		}
	}
	return false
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
	req codexJobRequest,
	redirectURI string,
) (string, error) {
	return m.driveLoginLoop(ctx, s, ep, sess, listener, job, idx, acc, req, redirectURI, false)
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
	req codexJobRequest,
	redirectURI string,
	stopOnChatGPTReady bool,
) (string, error) {
	emailFilled := false
	emailSubmitted := false
	emailSubmitAttempts := 0
	emailSubmitSawSpinner := false
	var emailFirstSeenAt time.Time
	var lastEmailSubmitAt time.Time
	passwordFilled := false
	passwordSubmitted := false
	passwordSubmitAttempts := 0
	passwordSubmitSawSpinner := false
	var lastPasswordSubmitAt time.Time
	loginButtonClicks := 0
	var lastLoginButtonClickAt time.Time
	switchPasswordAttempts := 0
	var lastSwitchPasswordAt time.Time
	var emailCodeFirstSeenAt time.Time
	switchCodeClicked := false
	totpAttempts := 0
	var lastTOTPSubmitAt time.Time
	consentClicks := 0
	humanNotified := false
	codePrompted := false
	lastErr := ""
	lastPageKey := ""
	var observedCBFirstAt time.Time
	usedEmailCodes := make(map[string]bool)

	var mailCfg codexMailConfig
	var smsCfg codexSMSConfig
	if s != nil && s.store != nil {
		if mc, _, _, _, err := s.store.loadAllCodexIntegrations(ctx); err == nil {
			mailCfg = mc
		}
		if req.SMSEnabled {
			if sc, err := s.store.loadCodexSMSConfig(ctx); err == nil {
				smsCfg = sc
			}
		}
	}
	if req.SMSEnabled {
		smsCfg.Enabled = true
		if strings.TrimSpace(req.SMSAPIKey) != "" {
			smsCfg.APIKey = strings.TrimSpace(req.SMSAPIKey)
		}
		if strings.TrimSpace(req.SMSBaseURL) != "" {
			smsCfg.BaseURL = normalizeSMSBaseURL(req.SMSBaseURL)
		} else if smsCfg.BaseURL == "" {
			smsCfg.BaseURL = defaultChataiSMSBaseURL
		}
		if strings.TrimSpace(req.SMSCountry) != "" {
			smsCfg.Country = normalizeSMSCountry(req.SMSCountry)
		} else if smsCfg.Country == "" {
			smsCfg.Country = defaultChataiSMSCountry
		}
	} else {
		smsCfg = codexSMSConfig{}
	}
	smsAutoReady := smsCfg.Enabled && smsCfg.APIKey != ""
	smsPollInterval := ep.SMSPollInterval
	if smsPollInterval <= 0 {
		smsPollInterval = smsDefaultPollInterval
	}
	smsCodeTimeout := ep.SMSCodeWaitTimeout
	if smsCodeTimeout <= 0 {
		smsCodeTimeout = smsDefaultCodeTimeout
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

	var activeSMSOrder *smsOrder
	smsPhoneAttempts := 0
	smsPhoneSubmitted := false
	smsPhoneTriggerClicks := 0
	smsManualPhoneNotified := false
	smsCodeSubmitted := false
	var smsCodeSubmittedAt time.Time
	var smsPollCancel context.CancelFunc
	smsPollOrderID := ""
	smsCodeCh := make(chan string, 1)
	smsErrCh := make(chan error, 1)
	stopSMSPoll := func() {
		if smsPollCancel != nil {
			smsPollCancel()
			smsPollCancel = nil
		}
		smsPollOrderID = ""
	}
	startSMSPoll := func(ord *smsOrder) {
		if ord == nil || ord.ActivationID == "" || !smsAutoReady {
			return
		}
		if smsPollCancel != nil && smsPollOrderID == ord.ActivationID {
			return
		}
		stopSMSPoll()
		for {
			select {
			case <-smsCodeCh:
			case <-smsErrCh:
			default:
				goto launchPoller
			}
		}
	launchPoller:
		pollCtx, pollCancel := context.WithCancel(ctx)
		smsPollCancel = pollCancel
		smsPollOrderID = ord.ActivationID
		go func(pCtx context.Context, cfg codexSMSConfig, targetOrd *smsOrder) {
			code, err := smsPollCode(pCtx, s.client, cfg, targetOrd, smsPollInterval, smsCodeTimeout, func(line string) {
				job.addLog(acc.Email, line)
			})
			if err != nil {
				if errors.Is(err, context.Canceled) && ctx.Err() == nil {
					return
				}
				select {
				case smsErrCh <- err:
				default:
				}
				return
			}
			select {
			case smsCodeCh <- code:
			default:
			}
		}(pollCtx, smsCfg, ord)
	}
	defer stopSMSPoll()
	defer func() {
		if activeSMSOrder != nil && !activeSMSOrder.Completed && activeSMSOrder.Status != "canceled" && smsAutoReady {
			cancelCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			_, _ = smsCancelOrder(cancelCtx, s.client, smsCfg, activeSMSOrder, func(line string) {
				job.addLog(acc.Email, line)
			})
		}
	}()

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
				// When local callback listener is active, give the browser a brief moment to
				// hit the local HTTP handler and render the callback page before falling back
				// to the raw Network.requestWillBeSent URL.
				if listener == nil {
					return cb, nil
				}
				if observedCBFirstAt.IsZero() {
					observedCBFirstAt = time.Now()
				} else if time.Since(observedCBFirstAt) >= 800*time.Millisecond {
					return cb, nil
				}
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
			if strings.Contains(low, "deleted or deactivated") ||
				strings.Contains(low, "has been deleted") ||
				strings.Contains(low, "was deleted") ||
				strings.Contains(low, "account has been deactivated") ||
				strings.Contains(low, "account is deactivated") ||
				strings.Contains(low, "do not have an account") ||
				strings.Contains(st.ErrorText, "已被删除") ||
				strings.Contains(st.ErrorText, "已停用") {
				return "", errors.New("上游账号已被删除或停用: " + sanitizeUpstreamMessage(st.ErrorText, acc.Password, acc.TOTPSecret, smsCfg.APIKey))
			}
			if strings.Contains(low, "wrong email or password") ||
				strings.Contains(low, "incorrect email") ||
				strings.Contains(low, "invalid credentials") ||
				strings.Contains(st.ErrorText, "密码错误") ||
				strings.Contains(st.ErrorText, "邮箱或密码不正确") ||
				strings.Contains(st.ErrorText, "电子邮件地址或密码不正确") {
				return "", errors.New("上游登录拒绝：邮箱或密码不正确")
			}
			job.addLog(acc.Email, "页面返回验证提示: "+sanitizeUpstreamMessage(st.ErrorText, acc.Password, acc.TOTPSecret, smsCfg.APIKey))
		}
		if strings.Contains(strings.ToLower(st.Title), "authentication error") || strings.Contains(strings.ToLower(st.ErrorText), "copy diagnostics") {
			detail := sanitizeUpstreamMessage(st.ErrorText, acc.Password, acc.TOTPSecret, smsCfg.APIKey)
			if detail != "" {
				return "", errors.New("OpenAI 登录报错（Authentication Error）: " + detail)
			}
			return "", errors.New("OpenAI 返回 Authentication Error（账号异常或当前出口 IP 被风控）")
		}

		if st.HasPhoneTrigger && smsAutoReady && smsPhoneTriggerClicks < 2 {
			smsPhoneTriggerClicks++
			job.setAccountProgress(idx, 56)
			job.setAccountState(idx, "running", "进入手机号验证页面", "", "running", "")
			job.addLog(acc.Email, "[SMS] 检测到 OpenAI 提示手机号验证，正在点击进入短信验证")
			_, _ = cdpClickButton(ctx, sess, []string{"send code via sms", "via sms", "verify phone", "verify your phone", "phone", "verify", "continue", "通过短信验证", "验证手机号", "手机验证", "继续"}, []string{`button[type="submit"]`})
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(400 * time.Millisecond):
				continue
			}
		}

		if st.HasPhone {
			if !smsAutoReady {
				if !smsManualPhoneNotified {
					smsManualPhoneNotified = true
					msg := "检测到 OpenAI 要求手机号验证（未勾选自动接码）：请在远程浏览器画面中手动完成验证，或勾选「自动手机号接码」并填写接码密钥"
					job.setAccountState(idx, "waiting_human", "等待手机号验证", msg, "waiting_human", msg)
					job.addLog(acc.Email, msg)
				}
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(1 * time.Second):
					continue
				}
			}

			if smsPhoneSubmitted && isPhoneRejectionError(st.ErrorText) {
				stopSMSPoll()
				job.addLog(acc.Email, "[SMS] 当前手机号被 OpenAI 拒绝（"+sanitizeUpstreamMessage(st.ErrorText, smsCfg.APIKey)+"），正在取消原号码并尝试换号...")
				if activeSMSOrder != nil {
					cancelCtx, cancelFn := context.WithTimeout(ctx, 10*time.Second)
					_, _ = smsCancelOrder(cancelCtx, s.client, smsCfg, activeSMSOrder, func(line string) {
						job.addLog(acc.Email, line)
					})
					cancelFn()
					activeSMSOrder = nil
				}
				smsPhoneSubmitted = false
				lastErr = ""
			}

			if !smsPhoneSubmitted {
				if smsPhoneAttempts >= maxSMSPhoneAttempts {
					return "", fmt.Errorf("自动手机号接码已连续更换 %d 个号码仍未成功，请稍后重试或切换接码渠道", maxSMSPhoneAttempts)
				}
				smsPhoneAttempts++
				job.setAccountProgress(idx, 58)
				job.setAccountState(idx, "running", fmt.Sprintf("自动获取接码手机号（第 %d/%d 次）", smsPhoneAttempts, maxSMSPhoneAttempts), "", "running", "")
				order, reqErr := smsRequestNumber(ctx, s.client, smsCfg, func(line string) {
					job.addLog(acc.Email, line)
				})
				if reqErr != nil {
					return "", reqErr
				}
				activeSMSOrder = order
				job.addLog(acc.Email, fmt.Sprintf("[SMS] 已获取美国手机号 %s（订单 %s），正在自动填入并发送短信验证码", maskPhoneForLog(order.Phone), order.ActivationID))
				job.setAccountState(idx, "running", "填入手机号并发送短信验证码", "手机号 "+maskPhoneForLog(order.Phone), "running", "")

				ok, fillErr := cdpFillPhoneNumber(ctx, sess, order.Phone)
				if fillErr != nil || !ok {
					return "", fmt.Errorf("填入手机号到页面失败: %v", fillErr)
				}
				clicked, _ := cdpClickButton(ctx, sess, []string{
					"send code via sms", "via sms", "send sms", "send code", "text message",
					"continue", "next", "verify", "submit",
					"通过短信发送", "发送验证码", "获取验证码", "短信验证", "继续", "下一步",
				}, []string{`button[type="submit"]`, `input[type="submit"]`})
				if !clicked {
					_ = sess.DispatchKeyInput(ctx, "Enter", "")
				}
				smsPhoneSubmitted = true
				smsCodeSubmitted = false
				// Pre-start SMS polling immediately upon submitting the phone number so polling overlaps with OpenAI's OTP page transition.
				startSMSPoll(order)
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(450 * time.Millisecond):
					continue
				}
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(250 * time.Millisecond):
				continue
			}
		} else if smsManualPhoneNotified {
			smsManualPhoneNotified = false
			job.setAccountState(idx, "running", "手机号验证已完成，继续授权", "", "running", "")
		}

		// If OpenAI's login/password form submit button is currently spinning/loading (grey spinner),
		// wait calmly without touching inputs, re-clicking, or triggering unrelated buttons.
		if st.IsFormSubmitting {
			now := time.Now()
			if emailSubmitted && !st.HasPassword {
				emailSubmitSawSpinner = true
				lastEmailSubmitAt = now
			}
			if passwordSubmitted && st.HasPassword {
				passwordSubmitSawSpinner = true
				lastPasswordSubmitAt = now
			}
			var spinCbCh <-chan string
			if !stopOnChatGPTReady && listener != nil {
				spinCbCh = listener.callback
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case cb := <-spinCbCh:
				return cb, nil
			case <-time.After(200 * time.Millisecond):
				continue
			}
		}

		if st.HasLoginButton && loginButtonClicks < 4 && (loginButtonClicks == 0 || time.Since(lastLoginButtonClickAt) >= 1200*time.Millisecond) {
			clicked, _ := cdpClickButton(ctx, sess, []string{"登录", "立即登录", "继续登录", "登录或注册", "使用 ChatGPT 登录", "log in", "sign in", "log in or sign up", "sign in with chatgpt", "log in to chatgpt", "continue with email"}, []string{`[data-testid="login-button"]`, `[data-testid="auth-login-button"]`})
			if clicked {
				loginButtonClicks++
				lastLoginButtonClickAt = time.Now()
				job.setAccountState(idx, "running", "点击登录按钮", "", "running", "")
				job.addLog(acc.Email, fmt.Sprintf("检测到登录入口按钮，已自动点击进入登录页（第 %d 次）", loginButtonClicks))
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(300 * time.Millisecond):
					continue
				}
			}
		}

		if st.HasEmail && (!emailSubmitted || (emailSubmitAttempts < 5 && !st.HasPassword && st.ErrorText == "" &&
			((!emailSubmitSawSpinner && time.Since(lastEmailSubmitAt) >= 850*time.Millisecond) ||
				(emailSubmitSawSpinner && time.Since(lastEmailSubmitAt) >= 2600*time.Millisecond)))) {
			// On cold SSR load of auth.openai.com/log-in, wait for React hydration
			// (emailEl gains __reactProps$/__reactFiber$) and readyState === 'complete'
			// before our first fill+click so Attempt 1 never fires into an unhydrated SSR form.
			if !emailFilled && (!st.EmailHydrated || (st.ReadyState != "" && st.ReadyState != "complete")) {
				if emailFirstSeenAt.IsZero() {
					emailFirstSeenAt = time.Now()
				}
				maxHydrateWait := 600 * time.Millisecond
				if !st.EmailHydrated {
					maxHydrateWait = 4000 * time.Millisecond
				}
				if time.Since(emailFirstSeenAt) < maxHydrateWait {
					select {
					case <-ctx.Done():
						return "", ctx.Err()
					case <-time.After(60 * time.Millisecond):
						continue
					}
				}
			}
			job.setAccountProgress(idx, 35)
			job.setAccountState(idx, "running", "输入 GPT 邮箱", "", "running", "")
			emailSelectors := []string{
				`input[name="email"]`, `input[type="email"]`, `input[name="username"]`, `input[autocomplete="username"]`, `input[autocomplete="email"]`, `input#email-input`,
				`input[placeholder*="电子邮箱"]`, `input[placeholder*="邮箱"]`, `input[placeholder*="email" i]`, `input[aria-label*="电子邮箱"]`, `input[aria-label*="email" i]`,
			}
			var ok bool
			var err error
			if emailSubmitted {
				// On retry (previous click had no spinner/navigation), re-sync React's controlled
				// value tracker without clearing or selecting visible text, or refill if hydration reset it.
				ok, err = cdpSyncInputValue(ctx, sess, emailSelectors, acc.Email)
			} else {
				ok, err = cdpFillInput(ctx, sess, emailSelectors, acc.Email)
			}
			if err != nil || !ok {
				goto loopSleep
			}
			if !st.HasPassword {
				clicked, _ := cdpClickButton(ctx, sess, []string{"continue", "继续", "next", "下一步"}, []string{`button[type="submit"]`, `input[type="submit"]`})
				if !clicked {
					// Submit button is loading/disabled (spinner); wait quietly without re-selecting or re-typing.
					select {
					case <-ctx.Done():
						return "", ctx.Err()
					case <-time.After(220 * time.Millisecond):
						continue
					}
				}
				if !emailFilled {
					emailFilled = true
					job.addLog(acc.Email, "已填写邮箱并点击继续")
				} else if emailSubmitted {
					job.addLog(acc.Email, fmt.Sprintf("邮箱页仍未跳转，重试点击「继续」（第 %d 次）", emailSubmitAttempts+1))
				}
				emailSubmitted = true
				emailSubmitAttempts++
				lastEmailSubmitAt = time.Now()
				// Verify after 140ms whether the click was absorbed by an un-focused window or hydration race
				// (email input still focused & button still enabled/un-busy); if so, trigger Enter immediately
				// so Attempt 1 submits cleanly without waiting for a retry cycle.
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(140 * time.Millisecond):
				}
				var stillIdle bool
				_ = sess.EvalJSON(ctx, `(() => {
					const ae = document.activeElement;
					if (!ae || ae.tagName !== 'INPUT') return false;
					const form = ae.closest('form');
					if (!form) return false;
					const btn = Array.from(form.querySelectorAll('button, input[type="submit"]')).find(b => String(b.type || '').toLowerCase() === 'submit');
					if (!btn || btn.disabled || String(btn.getAttribute('aria-busy') || '').toLowerCase() === 'true' || String(btn.getAttribute('data-loading') || '').toLowerCase() === 'true') return false;
					return ((btn.innerText || btn.value || '').trim() !== '');
				})()`, &stillIdle)
				if stillIdle {
					_ = sess.DispatchKeyInput(ctx, "Enter", "")
				}
				continue
			} else {
				if !emailFilled {
					emailFilled = true
					job.addLog(acc.Email, "已填写邮箱")
				}
				emailSubmitted = true
				emailSubmitAttempts++
				lastEmailSubmitAt = time.Now()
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
			case <-time.After(350 * time.Millisecond):
				continue
			}
		}

		if st.HasPassword && acc.Password != "" && (!passwordSubmitted || (passwordSubmitAttempts < 4 && st.ErrorText == "" &&
			((!passwordSubmitSawSpinner && time.Since(lastPasswordSubmitAt) >= 750*time.Millisecond) ||
				(passwordSubmitSawSpinner && time.Since(lastPasswordSubmitAt) >= 2500*time.Millisecond)))) {
			job.setAccountProgress(idx, 50)
			job.setAccountState(idx, "running", "输入 GPT 密码", "", "running", "")
			pwSelectors := []string{
				`input[type="password"]`, `input[name="password"]`, `input[autocomplete="current-password"]`,
			}
			var ok bool
			var err error
			if passwordSubmitted {
				ok, err = cdpSyncInputValue(ctx, sess, pwSelectors, acc.Password)
			} else {
				ok, err = cdpFillInput(ctx, sess, pwSelectors, acc.Password)
			}
			if err != nil || !ok {
				goto loopSleep
			}
			if !passwordFilled {
				passwordFilled = true
				job.addLog(acc.Email, "已填写密码，等待提交登录")
			} else if passwordSubmitted {
				job.addLog(acc.Email, "密码页仍未跳转，重试提交登录")
			}
			clicked, _ := cdpClickButton(ctx, sess, []string{"continue", "继续", "log in", "sign in", "登录"}, []string{`button[type="submit"]`, `input[type="submit"]`})
			if !clicked {
				// Submit button is still in loading spinner state; wait calmly until it becomes clickable.
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(220 * time.Millisecond):
					continue
				}
			}
			passwordSubmitted = true
			passwordSubmitAttempts++
			lastPasswordSubmitAt = time.Now()
			if passwordSubmitAttempts >= 3 && !passwordSubmitSawSpinner {
				_ = sess.DispatchKeyInput(ctx, "Enter", "")
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(220 * time.Millisecond):
				continue
			}
		}

		// When OpenAI lands on the email-verification code screen ("检查你的收件箱") and offers
		// "使用密码继续" while we have the account password, ALWAYS switch to password login first
		// (and never type a 2FA code into an email-verification field).
		if !st.HasPassword && !st.IsTOTP && st.HasSwitchToPassword && acc.Password != "" &&
			switchPasswordAttempts < 3 && (switchPasswordAttempts == 0 || time.Since(lastSwitchPasswordAt) >= 1500*time.Millisecond) {
			clicked, _ := cdpClickButton(ctx, sess, []string{"使用密码继续", "使用密码登录", "用密码继续", "用密码登录", "密码登录", "改用密码", "continue with password", "log in with password", "sign in with password", "use password"}, nil)
			if clicked {
				switchPasswordAttempts++
				lastSwitchPasswordAt = time.Now()
				passwordFilled = false
				passwordSubmitted = false
				passwordSubmitAttempts = 0
				passwordSubmitSawSpinner = false
				emailCodeFirstSeenAt = time.Time{}
				job.setAccountState(idx, "running", "切换为密码登录", "", "running", "")
				job.addLog(acc.Email, fmt.Sprintf("检测到邮箱验证码登录页，已自动点击「使用密码继续」切换密码登录（第 %d 次）", switchPasswordAttempts))
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(450 * time.Millisecond):
					continue
				}
			}
		}

		if st.HasCode {
			// If we just landed on an email-verification page and have a password, wait briefly (up to 1s)
			// for the bottom "使用密码继续" button to finish rendering before falling back to email code input.
			if st.IsEmailCode && acc.Password != "" && !st.HasSwitchToPassword && switchPasswordAttempts == 0 {
				if emailCodeFirstSeenAt.IsZero() {
					emailCodeFirstSeenAt = time.Now()
				}
				if time.Since(emailCodeFirstSeenAt) < 1*time.Second {
					select {
					case <-ctx.Done():
						return "", ctx.Err()
					case <-time.After(220 * time.Millisecond):
						continue
					}
				}
			}
			isSMSStage := (st.IsSMSCode || (smsPhoneSubmitted && activeSMSOrder != nil && !st.IsTOTP && !st.IsEmailCode))
			if isSMSStage && activeSMSOrder != nil && smsAutoReady && !smsCodeSubmitted {
				if !codePrompted {
					codePrompted = true
					job.setAccountProgress(idx, 66)
					job.drainInput()
					job.setAwaitingInput(true)
					msg := fmt.Sprintf("正在自动轮询接码平台获取短信验证码（%s），收到后自动回填（也可手动输入覆盖）", maskPhoneForLog(activeSMSOrder.Phone))
					job.setAccountState(idx, "waiting_email_code", "等待自动短信接码", msg, "waiting_email_code", msg)
					job.addLog(acc.Email, "[SMS] "+msg)

					startSMSPoll(activeSMSOrder)
				}
				select {
				case <-ctx.Done():
					stopSMSPoll()
					job.setAwaitingInput(false)
					return "", ctx.Err()
				case smsCode := <-smsCodeCh:
					stopSMSPoll()
					job.setAwaitingInput(false)
					if smsCode != "" {
						job.setAccountProgress(idx, 70)
						job.setAccountState(idx, "running", "自动回填短信验证码", "", "running", "")
						ok, err := cdpFillOTPCode(ctx, sess, smsCode)
						if err == nil && ok {
							smsCodeSubmitted = true
							smsCodeSubmittedAt = time.Now()
							smsPhoneSubmitted = false
							job.addLog(acc.Email, "[SMS] 已收到并自动回填 6 位短信验证码，正在提交验证...")
							clicked, _ := cdpClickButton(ctx, sess, []string{"continue", "verify", "submit", "继续", "验证", "确认"}, []string{`button[type="submit"]`, `input[type="submit"]`})
							if !clicked {
								_ = sess.DispatchKeyInput(ctx, "Enter", "")
							}
							codePrompted = false
							select {
							case <-ctx.Done():
								return "", ctx.Err()
							case <-time.After(400 * time.Millisecond):
							}
						}
					}
				case smsErr := <-smsErrCh:
					stopSMSPoll()
					job.setAwaitingInput(false)
					codePrompted = false
					// If 60s elapsed without SMS code or order canceled, cancel/refund old order and switch to a new phone (up to 5 times).
					if (errors.Is(smsErr, errSMSCodeTimeout) || errors.Is(smsErr, errSMSOrderCanceled)) && smsPhoneAttempts < maxSMSPhoneAttempts {
						var lateCode string
						if activeSMSOrder != nil {
							cancelCtx, cancelFn := context.WithTimeout(ctx, 10*time.Second)
							lateCode, _ = smsCancelOrder(cancelCtx, s.client, smsCfg, activeSMSOrder, func(line string) {
								job.addLog(acc.Email, line)
							})
							cancelFn()
						}
						if lateCode != "" {
							job.addLog(acc.Email, "[SMS] 换号瞬间收到 6 位短信验证码，直接回填提交")
							if ok, err := cdpFillOTPCode(ctx, sess, lateCode); err == nil && ok {
								smsCodeSubmitted = true
								smsCodeSubmittedAt = time.Now()
								smsPhoneSubmitted = false
								_, _ = cdpClickButton(ctx, sess, []string{"continue", "verify", "submit", "继续", "验证", "确认"}, []string{`button[type="submit"]`, `input[type="submit"]`})
								continue
							}
						}
						job.addLog(acc.Email, fmt.Sprintf("[SMS] %v，准备自动更换新手机号（已尝试 %d/%d 次）", smsErr, smsPhoneAttempts, maxSMSPhoneAttempts))
						activeSMSOrder = nil
						smsPhoneSubmitted = false
						smsCodeSubmitted = false
						clickedBack, _ := cdpClickButton(ctx, sess, []string{
							"change phone", "different phone", "edit phone", "change number", "back", "go back",
							"更换手机号", "修改手机号", "换一个号码", "返回",
						}, []string{`a[href*="phone"]`, `button[aria-label*="back" i]`})
						if !clickedBack {
							_ = sess.EvalJSON(ctx, `(() => { window.history.back(); return true; })()`, nil)
						}
						select {
						case <-ctx.Done():
							return "", ctx.Err()
						case <-time.After(500 * time.Millisecond):
						}
						continue
					}
					return "", fmt.Errorf("自动获取短信验证码失败: %w", smsErr)
				case manualCode := <-job.inputCh:
					stopSMSPoll()
					job.setAwaitingInput(false)
					if manualCode != "" {
						job.setAccountState(idx, "running", "提交手动输入的短信验证码", "", "running", "")
						ok, err := cdpFillOTPCode(ctx, sess, manualCode)
						if err == nil && ok {
							smsCodeSubmitted = true
							smsCodeSubmittedAt = time.Now()
							smsPhoneSubmitted = false
							job.addLog(acc.Email, "[SMS] 已填入用户手动提交的短信验证码")
							_, _ = cdpClickButton(ctx, sess, []string{"continue", "verify", "submit", "继续", "验证", "确认"}, []string{`button[type="submit"]`})
							codePrompted = false
						}
					}
				case <-time.After(200 * time.Millisecond):
				}
				continue
			}

			if isSMSStage && smsCodeSubmitted && time.Since(smsCodeSubmittedAt) < 6*time.Second {
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(250 * time.Millisecond):
				}
				continue
			}

			if (st.IsTOTP || (!st.IsEmailCode && !isSMSStage && acc.TOTPSecret != "")) && acc.TOTPSecret != "" && totpAttempts < 3 {
				if totpAttempts > 0 && st.ErrorText == "" && time.Since(lastTOTPSubmitAt) < 6*time.Second {
					select {
					case <-ctx.Done():
						return "", ctx.Err()
					case <-time.After(250 * time.Millisecond):
						continue
					}
				}
				job.setAccountProgress(idx, 62)
				job.setAccountState(idx, "running", "生成并填写 2FA 验证码", "", "running", "")
				code, err := job.nextTOTPCode(ctx, acc.TOTPSecret)
				if err != nil {
					return "", fmt.Errorf("生成 2FA 验证码失败: %w", err)
				}
				totpAttempts++
				ok, err := cdpFillOTPCode(ctx, sess, code)
				if err == nil && ok {
					lastTOTPSubmitAt = time.Now()
					job.addLog(acc.Email, fmt.Sprintf("已自动填写 6 位 2FA 验证码（第 %d 次）", totpAttempts))
					_, _ = cdpClickButton(ctx, sess, []string{"continue", "verify", "submit", "继续", "验证", "确认"}, []string{`button[type="submit"]`, `input[type="submit"]`})
					select {
					case <-ctx.Done():
						return "", ctx.Err()
					case <-time.After(320 * time.Millisecond):
						continue
					}
				}
			} else {
				if !codePrompted {
					codePrompted = true
					job.setAccountProgress(idx, 58)
					job.drainInput()
					job.setAwaitingInput(true)
					autoMail := !isSMSStage && mailConfigMatchesEmail(mailCfg, acc.Email)
					msg := "OpenAI 要求输入邮箱或一次性验证码：可在下方输入验证码提交，或直接打开实时浏览器画面填写"
					if isSMSStage {
						msg = "OpenAI 要求输入手机短信验证码：可在下方输入验证码提交，或直接打开实时浏览器画面填写"
					}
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
					job.setAccountState(idx, "waiting_email_code", "等待验证码", msg, "waiting_email_code", msg)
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
						ok, err := cdpFillOTPCode(ctx, sess, autoCode)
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
						ok, err := cdpFillOTPCode(ctx, sess, manualCode)
						if err == nil && ok {
							job.addLog(acc.Email, "已填写用户提交的验证码")
							_, _ = cdpClickButton(ctx, sess, []string{"continue", "verify", "继续", "验证"}, []string{`button[type="submit"]`})
							codePrompted = false
						}
					}
				case <-time.After(250 * time.Millisecond):
				}
				continue
			}
		} else if codePrompted {
			stopMailPoll()
			stopSMSPoll()
			codePrompted = false
			job.setAwaitingInput(false)
		}

		if !stopOnChatGPTReady && st.HasConsent && consentClicks < 4 {
			consentClicks++
			job.setAccountProgress(idx, 72)
			job.setAccountState(idx, "running", "确认 Codex OAuth 授权", "", "running", "")
			job.addLog(acc.Email, "正在确认 OAuth 授权页面")
			_, _ = cdpClickButton(ctx, sess, []string{"allow", "authorize", "continue", "codex", "允许", "授权", "继续"}, []string{`button[type="submit"]`})
			var cbCh <-chan string
			if listener != nil {
				cbCh = listener.callback
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case cb := <-cbCh:
				return cb, nil
			case <-time.After(300 * time.Millisecond):
				continue
			}
		}

	loopSleep:
		var loopCbCh <-chan string
		if !stopOnChatGPTReady && listener != nil {
			loopCbCh = listener.callback
		}
		select {
		case <-ctx.Done():
			job.setAwaitingInput(false)
			return "", ctx.Err()
		case cb := <-loopCbCh:
			return cb, nil
		case <-time.After(110 * time.Millisecond):
		}
	}
}

type mfaPageState struct {
	URL                 string `json:"url"`
	ReadyState          string `json:"readyState"`
	StaleMarker         string `json:"staleMarker"`
	IsSecurityPage      bool   `json:"isSecurityPage"`
	IsSecuritySubView   bool   `json:"isSecuritySubView"`
	IsLoginPage         bool   `json:"isLoginPage"`
	HasHumanChallenge   bool   `json:"hasHumanChallenge"`
	HasMFASwitch        bool   `json:"hasMFASwitch"`
	MFASwitchOn         bool   `json:"mfaSwitchOn"`
	MFASwitchInView     bool   `json:"mfaSwitchInView"`
	HasSecurityRecs     bool   `json:"hasSecurityRecs"`
	HasSecurityTab      bool   `json:"hasSecurityTab"`
	HasSettingsMenuItem bool   `json:"hasSettingsMenuItem"`
	HasProfileButton    bool   `json:"hasProfileButton"`
	HasEnrollModal      bool   `json:"hasEnrollModal"`
	HasEnrollIntroBtn   bool   `json:"hasEnrollIntroBtn"`
	HasEnrollNextBtn    bool   `json:"hasEnrollNextBtn"`
	HasDisableButton    bool   `json:"hasDisableButton"`
	HasEnableButton     bool   `json:"hasEnableButton"`
	HasRevealSecretBtn  bool   `json:"hasRevealSecretBtn"`
	SecretCandidate     string `json:"secretCandidate"`
	HasCodeInput        bool   `json:"hasCodeInput"`
	HasConfirmDisable   bool   `json:"hasConfirmDisable"`
	HasDoneButton       bool   `json:"hasDoneButton"`
	RecoveryCode        string `json:"recoveryCode"`
	ErrorText           string `json:"errorText"`
	DialogSnippet       string `json:"dialogSnippet"`
	ButtonsSnippet      string `json:"buttonsSnippet"`
}

const jsMFAContextHelper = `
  const isVisible = el => {
    if (!el) return false;
    if (String(el.getAttribute('aria-hidden') || '').toLowerCase() === 'true') return false;
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
    if (st.clip === 'rect(0px, 0px, 0px, 0px)' || st.clipPath === 'inset(50%)') return false;
    const r = el.getBoundingClientRect();
    if (r.width <= 1 && r.height <= 1) return false;
    return r.width > 0 && r.height > 0;
  };
  const isInViewport = el => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    const vh = window.innerHeight || document.documentElement.clientHeight || 0;
    const vw = window.innerWidth || document.documentElement.clientWidth || 0;
    if (r.top < 0 || r.bottom > vh || r.left < 0 || r.right > vw) return false;
    let cur = el.parentElement;
    while (cur && cur !== document.body && cur !== document.documentElement) {
      const st = window.getComputedStyle(cur);
      if (st && (st.overflowY === 'auto' || st.overflowY === 'scroll' || st.overflowY === 'hidden' || st.overflowY === 'clip')) {
        const cr = cur.getBoundingClientRect();
        if (cr.height > 0 && (r.top < cr.top - 2 || r.bottom > cr.bottom + 2)) {
          return false;
        }
      }
      cur = cur.parentElement;
    }
    return true;
  };
  const isElementDisabled = el => !el || Boolean(el.disabled) || String(el.getAttribute('aria-disabled') || '').toLowerCase() === 'true';
  const txtOf = el => ((el.innerText || el.getAttribute('aria-label') || '')).trim();
  const mfaKeywordRe = /multi-?factor|two-?factor|authenticator|2fa|mfa|两步验证|多因素|多重验证|身份验证器|验证器应用/i;
  const mfaTestIdRe = /mfa|2fa|totp|two-?factor|multi-?factor|authenticator/i;
  const mfaDisabledTextRe = /\b(not configured|not enabled|disabled|turned off)\b|未配置|未开启|未启用|已关闭/i;
  const nonTotpMethodRe = /\b(sms|text\s*message|phone\s*number|passkey|webauthn|active\s*sessions?|login\s*sessions?|security\s*history|log\s*out|sign\s*out|account\s*pin|password)\b|短信|手机号|通行密钥|活动会话|登录会话|安全历史|退出登录|全部登出|PIN\s*码|登录密码/i;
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

    // Phase 1E: Immediate label-bearing container veto (allows up to 6 hops for switch wrappers).
    let immediateRow = btn.parentElement;
    for (let hop = 0; immediateRow && immediateRow !== document.body && immediateRow !== document.documentElement && hop < 6; hop++) {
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

  const findMFASwitch = () => {
    const roleSwitches = Array.from(document.querySelectorAll('[role="switch"]')).filter(isVisible);
    const hitRole = roleSwitches.find(sw => isInMFAContext(sw, false));
    if (hitRole) return hitRole;
    const checkboxes = Array.from(document.querySelectorAll('input[type="checkbox"]')).filter(isVisible);
    return checkboxes.find(sw => isInMFAContext(sw, false)) || null;
  };
`

const jsInspectMFAPage = `(() => {
` + jsMFAContextHelper + `
  const bodyText = (document.body ? document.body.innerText : '') || '';
  const lower = bodyText.toLowerCase();
  const lowerTitle = String(document.title || '').toLowerCase();
  const url = String(window.location.href || '');
  const isAuthErrorPage =
    lowerTitle.includes('authentication error') ||
    lower.includes('authentication error') ||
    lower.includes('copy diagnostics');

  const visibleChallengeEl = Array.from(document.querySelectorAll('iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile"], iframe[src*="arkoselabs"], iframe[src*="recaptcha"], iframe[src*="hcaptcha"]')).find(isVisible);
  const hasHumanChallenge = Boolean(
    visibleChallengeEl ||
    lower.includes('verify you are human') ||
    bodyText.includes('请确认您是真人')
  );

  const lowerUrlEarly = String(url || '').toLowerCase();
  const isSecuritySubView = Boolean(
    (lowerUrlEarly.includes('/settings/security') && lowerUrlEarly.includes('view=')) ||
    Array.from(document.querySelectorAll('h1, h2, h3, [role="heading"]')).filter(isVisible).some(h => {
      const ht = (h.innerText || '').trim();
      return /^(活动会话|安全历史记录|active sessions|security history)$/i.test(ht);
    })
  );

  const buttons = Array.from(document.querySelectorAll('button, [role="button"], a')).filter(isVisible);
  const mfaSwitch = isSecuritySubView ? null : findMFASwitch();
  const hasMFASwitch = Boolean(mfaSwitch);
  const mfaSwitchOn = hasMFASwitch ? isSwitchOn(mfaSwitch) : false;
  const hasSecurityRecs = /安全建议|添加通行密钥|启用短信验证作为备用方式|security\s+recommendations?|recommended\s+actions?|security\s+tips/i.test(bodyText);

  const securityHeadingRe = /^(security|安全|安全设置|账号安全与登录|账户安全与登录|安全与登录|security\s*&\s*login)$|multi-?factor|two-?factor|authenticator|2fa|mfa|两步验证|多因素|多重验证|账号安全|账户安全/i;
  const hasVisibleSecurityPanel = Array.from(document.querySelectorAll('[data-testid*="security" i], [data-testid*="mfa" i], [data-testid*="2fa" i]')).some(isVisible);
  const hasVisibleSecurityHeading = Array.from(document.querySelectorAll('h1, h2, h3, h4, [role="heading"]')).filter(isVisible).some(h => securityHeadingRe.test((h.innerText || '').trim()));
  const isSecurityPage = !isSecuritySubView && (hasVisibleSecurityPanel || hasVisibleSecurityHeading || hasMFASwitch);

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
  const activeDialogButtons = activeDialog ? Array.from(activeDialog.querySelectorAll('button, [role="button"], [role="tab"], a')).filter(isVisible) : [];

  const textDisableButton = buttons.find(b => {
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
  }) || null;
  const hasTextDisableButton = Boolean(textDisableButton);

  const textEnableButton = buttons.find(b => {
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
  }) || null;
  const hasTextEnableButton = Boolean(textEnableButton);

  const mfaPrimaryControl = mfaSwitch || textDisableButton || textEnableButton || null;
  const mfaSwitchInView = Boolean(mfaPrimaryControl && isInViewport(mfaPrimaryControl));

  const hasDisableButton = !isSecuritySubView && ((hasMFASwitch && mfaSwitchOn) || hasTextDisableButton);
  const hasEnableButton = !isSecuritySubView && ((hasMFASwitch && !mfaSwitchOn) || hasTextEnableButton);

  const isRemoveModal = Boolean(
    activeDialog &&
    /移除验证器|删除验证器|停用验证器|关闭两步验证|要移除身份验证方式|移除身份验证方式|移除此验证方式|无法再使用此方式登录|remove authenticator|delete authenticator|remove authentication method|remove verification method|remove this method|no longer be able to use this method|disable two-?factor|disable multi-?factor|turn off/i.test(activeDialogText) &&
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
    if (!trimmed || trimmed.length > 120) return '';
    if (trimmed.toLowerCase().startsWith('otpauth://')) return trimmed;
    if (!/^[A-Za-z2-7\s-]+$/.test(trimmed)) return '';
    const compact = trimmed.replace(/[\s-]+/g, '').toUpperCase();
    if (!/^[A-Z2-7]{16,64}$/.test(compact)) return '';
    if (/[2-7]/.test(compact) || compact.length >= 26) return compact;
    return '';
  };
  if (!secretCandidate) {
    const secretNodes = Array.from(document.querySelectorAll('[data-testid*="secret" i], [data-totp-secret], code, pre, kbd, input[readonly], textarea[readonly], [class*="secret" i], [class*="mono" i]')).filter(isVisible);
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
    const dialogNodes = Array.from(activeDialog.querySelectorAll('div, span, p, strong, b, code, pre, kbd, input, textarea')).filter(isVisible);
    for (const node of dialogNodes) {
      if (node.children && node.children.length > 2) continue;
      const val = (node.getAttribute('data-totp-secret') || node.value || node.innerText || '').trim();
      const hit = extractBase32FromText(val);
      if (hit) {
        secretCandidate = hit;
        break;
      }
    }
  }
  if (!secretCandidate && activeDialogText) {
    const lines = activeDialogText.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    for (let i = 0; i < lines.length; i++) {
      // Check two consecutive wrapped Base32 lines first (e.g. 22 chars + 10 chars = 32-char secret).
      if (i + 1 < lines.length && /^[A-Za-z2-7\s-]{6,}$/.test(lines[i]) && /^[A-Za-z2-7\s-]{6,}$/.test(lines[i + 1])) {
        const joined = extractBase32FromText(lines[i] + lines[i + 1]);
        if (joined) {
          secretCandidate = joined;
          break;
        }
      }
      const hit = extractBase32FromText(lines[i]);
      if (hit) {
        secretCandidate = hit;
        break;
      }
    }
  }

  // Only click "reveal manual key" / "密钥" tab when the Base32 secret is NOT yet displayed.
  const revealCandidates = activeDialog ? activeDialogButtons : buttons;
  const hasRevealSecretBtn = !secretCandidate && revealCandidates.some(b => {
    const raw = txtOf(b);
    const t = raw.toLowerCase();
    if (b.getAttribute('aria-selected') === 'true' || b.getAttribute('data-state') === 'active') {
      return false;
    }
    if (raw.includes('二维码') && !raw.includes('无法扫描') && !raw.includes('无法扫码')) {
      return false;
    }
    if (raw.includes('复制密钥') || raw === '复制' || (t.includes('qr code') && !t.includes("can't scan") && !t.includes('trouble scanning')) || t.includes('copy key') || t === 'copy') {
      return false;
    }
    return b.getAttribute('data-testid') === 'mfa-reveal-secret' ||
      raw === '密钥' || t === 'key' || t === 'setup key' ||
      t.includes('trouble scanning') || t.includes("can't scan") || t.includes('enter code manually') ||
      t.includes('enter key manually') || t.includes('enter setup key') || t.includes('use setup key') ||
      t.includes('show key') || t.includes('show secret') || t.includes('manual') ||
      raw.includes('无法扫描') || raw.includes('无法扫码') || raw.includes('手动输入') || raw.includes('手动设置') ||
      raw.includes('改用密钥') || raw.includes('显示密钥') || raw.includes('获取密钥') || raw.includes('查看密钥') || raw.includes('使用密钥') || raw.includes('设置密钥');
  });

  let recoveryCode = '';
  const recNode = Array.from(document.querySelectorAll('[data-testid*="recovery" i], [data-recovery-code], [class*="recovery" i] code, [class*="recovery" i] pre')).find(isVisible);
  if (recNode) {
    recoveryCode = (recNode.getAttribute('data-recovery-code') || recNode.innerText || '').trim();
  }

  const codeSelector = 'input[name="code"], input[autocomplete="one-time-code"], input[inputmode="numeric"], input[id*="code" i], input[id*="otp" i], input[data-testid*="mfa-code" i], input[placeholder="000000"], input[placeholder*="000"], input[placeholder*="验证码"], input[placeholder*="6 位"], input[placeholder*="6-digit" i], input[placeholder*="code" i], input[aria-label*="验证码"], input[aria-label*="code" i]';
  let codeEl = (activeDialog ? Array.from(activeDialog.querySelectorAll(codeSelector)).find(isVisible) : null) ||
    Array.from(document.querySelectorAll(codeSelector)).find(isVisible) || null;
  if (!codeEl && activeDialog && /关联验证器|验证器应用|输入验证码|authenticator|6\s*位|6-?digit|验证码|verification code/i.test(activeDialogText)) {
    codeEl = Array.from(activeDialog.querySelectorAll('input[type="text"], input[type="tel"], input[type="number"], input:not([type])')).find(el => isVisible(el) && !el.readOnly && !el.disabled) || null;
  }

  const hasEnrollModal = Boolean(
    activeDialog &&
    (/设置身份验证器应用|将账户添加到应用中|输入验证码|关联验证器|设置验证器|add account to app|link authenticator|set up authenticator|enter verification code|输入\s*6\s*位验证码|6-?digit/i.test(activeDialogText) ||
      (Boolean(secretCandidate) && (Boolean(codeEl) || activeDialogButtons.some(b => txtOf(b) === '继续' || txtOf(b).toLowerCase() === 'continue'))))
  );
  const hasDialogContinueBtn = Boolean(activeDialog) && activeDialogButtons.some(b => {
    const raw = txtOf(b);
    const t = raw.toLowerCase();
    return raw === '继续' || raw === '下一步' || t === 'continue' || t === 'next';
  });
  const hasEnrollIntroBtn = Boolean(
    activeDialog &&
    !codeEl &&
    !secretCandidate &&
    !hasRevealSecretBtn &&
    hasDialogContinueBtn &&
    /设置身份验证器应用|set up authenticator|apple\s*密码|google\s*身份验证器|microsoft\s*authenticator|authenticator app/i.test(activeDialogText) &&
    !/将账户添加到应用中|add account to app|二维码|qr\s*code|移除/i.test(activeDialogText)
  );
  const hasEnrollNextBtn = Boolean(
    activeDialog &&
    !codeEl &&
    Boolean(secretCandidate) &&
    hasDialogContinueBtn &&
    /将账户添加到应用中|add account to app|设置密钥|setup key|密钥/i.test(activeDialogText)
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
  const findSidebarProfileBtn = () => {
    if (String(window.location.pathname || '').toLowerCase().startsWith('/settings')) return null;
    const direct = Array.from(document.querySelectorAll('[data-testid="profile-button"], [data-testid="accounts-profile-button"], [data-testid*="profile" i], [data-testid*="user-menu" i], button[aria-label*="profile" i], button[aria-label*="account" i], button[aria-label*="个人资料"], button[aria-label*="账号"], button[aria-label*="账户"], [role="button"][aria-label*="profile" i], [role="button"][aria-label*="account" i], [role="button"][aria-label*="账号"], [role="button"][aria-label*="账户"]')).find(isVisible);
    if (direct) return direct;
    const navBtns = Array.from(document.querySelectorAll('nav button, nav [role="button"], nav [aria-haspopup="menu"], aside button, aside [role="button"], aside [aria-haspopup="menu"], [data-testid*="sidebar" i] button, [data-testid*="sidebar" i] [role="button"]')).filter(isVisible);
    let bottomBtn = null;
    let bestScore = -1;
    for (const b of navBtns) {
      const r = b.getBoundingClientRect();
      if (r.left < 320 && r.bottom >= window.innerHeight - 160) {
        const isTinyIcon = r.width <= 28 && r.height <= 28;
        const score = r.bottom + (isTinyIcon ? -80 : 0);
        if (score > bestScore) {
          bestScore = score;
          bottomBtn = b;
        }
      }
    }
    return bottomBtn;
  };
  const hasProfileButton = Boolean(findSidebarProfileBtn());
  const hasAuthEmailOrPassword = Boolean(
    Array.from(document.querySelectorAll('input[name="email"], input[type="email"], input[name="username"], input[autocomplete="username"], input[autocomplete="email"], input#email-input, input[placeholder*="电子邮箱"], input[placeholder*="邮箱"], input[placeholder*="email" i], input[type="password"], input[name="password"]')).find(isVisible)
  );
  const lowerUrl = String(url || '').toLowerCase();
  const isLoginUrl =
    lowerUrl.includes('/auth/login') ||
    lowerUrl.includes('auth.openai.com') ||
    lowerUrl.includes('auth0.openai.com') ||
    lowerUrl.includes('/u/login') ||
    lowerUrl.includes('/log-in');
  const hasLoginHeading = Array.from(document.querySelectorAll('h1, h2, h3, [role="heading"]')).filter(isVisible)
    .some(h => /登录或注册|log in or sign up|welcome back|欢迎回来/i.test((h.innerText || '').trim()));
  const isLoginPage = !isSecurityPage && (isLoginUrl || hasAuthEmailOrPassword || hasLoginHeading);

  let errorText = '';
  const errNodes = Array.from(document.querySelectorAll('[role="alert"], [data-error="true"], .error-message, [class*="error" i]')).filter(isVisible);
  for (const node of errNodes) {
    const t = (node.innerText || '').trim();
    const tl = t.toLowerCase();
    if (t && t.length < 240 && !tl.includes('cookie') && tl !== 'diagnostics' && !tl.startsWith('diagnostics\n') && tl !== 'diagnostics copy diagnostics') {
      errorText = t;
      break;
    }
  }
  if (isAuthErrorPage && (!errorText || errorText.toLowerCase().includes('copy diagnostics'))) {
    const mainEl = document.querySelector('main') || document.body;
    const rawMain = (mainEl && mainEl.innerText ? mainEl.innerText : bodyText || '').replace(/\s+/g, ' ').trim();
    const cleaned = rawMain.replace(/copy diagnostics/ig, '').replace(/diagnostics\s*$/ig, '').trim();
    if (cleaned) {
      errorText = cleaned.slice(0, 320);
    }
  }

  const dialogSnippet = activeDialogText
    ? activeDialogText.replace(/\s+/g, ' ').replace(/[A-Za-z2-7]{16,}/g, '[KEY]').slice(0, 140)
    : '';
  const buttonsSnippet = (activeDialog ? activeDialogButtons : buttons)
    .map(b => txtOf(b).replace(/\s+/g, ' '))
    .filter(t => t && t.length <= 28)
    .slice(0, 8)
    .join(' | ');

  return {
    url,
    readyState: String(document.readyState || ''),
    staleMarker: typeof window.__sakura_recheck_stale === 'string' ? window.__sakura_recheck_stale : '',
    isSecurityPage,
    isSecuritySubView,
    isLoginPage,
    hasHumanChallenge,
    hasMFASwitch,
    mfaSwitchOn,
    mfaSwitchInView,
    hasSecurityRecs,
    hasSecurityTab,
    hasSettingsMenuItem,
    hasProfileButton,
    hasEnrollModal,
    hasEnrollIntroBtn,
    hasEnrollNextBtn,
    hasDisableButton,
    hasEnableButton,
    hasRevealSecretBtn,
    secretCandidate,
    hasCodeInput: Boolean(codeEl),
    hasConfirmDisable,
    hasDoneButton,
    recoveryCode,
    errorText,
    dialogSnippet,
    buttonsSnippet
  };
})()`

func cdpToggleMFASwitch(ctx context.Context, sess *cdpSession, expectCurrentlyOn bool) (bool, error) {
	wantOn := "false"
	if expectCurrentlyOn {
		wantOn = "true"
	}
	js := `(() => {` + jsMFAContextHelper + `
		const expectOn = ` + wantOn + `;
		const target = findMFASwitch();
		if (!target || isSwitchOn(target) !== expectOn || isElementDisabled(target)) return false;
		target.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
		if (typeof target.focus === 'function') target.focus();
		target.click();
		return true;
	})()`
	var clicked bool
	err := sess.EvalJSON(ctx, js, &clicked)
	return clicked, err
}

// cdpScrollSecurityPageToMFA scrolls the ChatGPT Security settings page/container directly to the
// Multi-factor authentication (MFA) / Authenticator app section when top banners like "安全建议"
// push the 2FA switch below the fold, or incrementally scrolls the main settings pane when MFA
// controls are not yet mounted in view.
func cdpScrollSecurityPageToMFA(ctx context.Context, sess *cdpSession) (string, error) {
	return cdpScrollSecurityPageToMFAWithSettle(ctx, sess, false)
}

func cdpScrollSecurityPageToMFAWithSettle(ctx context.Context, sess *cdpSession, settleAfterModalClose bool) (string, error) {
	settleJS := "false"
	if settleAfterModalClose {
		settleJS = "true"
	}
	js := `(() => {` + jsMFAContextHelper + `
		const settle = ` + settleJS + `;
		const centerEl = el => {
			if (!el || typeof el.scrollIntoView !== 'function') return;
			el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
			if (settle) {
				requestAnimationFrame(() => {
					const cur = findMFASwitch() || el;
					if (cur && typeof cur.scrollIntoView === 'function') {
						cur.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
					}
				});
				setTimeout(() => {
					const cur = findMFASwitch() || el;
					if (cur && typeof cur.scrollIntoView === 'function') {
						cur.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
					}
				}, 250);
				setTimeout(() => {
					const cur = findMFASwitch() || el;
					if (cur && typeof cur.scrollIntoView === 'function') {
						cur.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
					}
				}, 600);
			}
		};
		// 1. If the MFA switch already exists in DOM, center it immediately.
		const sw = findMFASwitch();
		if (sw) {
			centerEl(sw);
			return 'scrolled_to_switch';
		}

		// 2. Otherwise look for the MFA / Authenticator section heading or row text and scroll it into view.
		const mfaSectionRe = /^(多因素身份验证|两步验证|双重验证|身份验证器应用|multi-?factor authentication|two-?factor authentication|authenticator app)/i;
		const headings = Array.from(document.querySelectorAll('h1, h2, h3, h4, [role="heading"], section, div, span, p')).filter(isVisible);
		for (const el of headings) {
			if (el.children && el.children.length > 3) continue;
			const t = (el.innerText || '').trim();
			if (!t || t.length > 80) continue;
			if (nonTotpMethodRe.test(t)) continue;
			if (mfaSectionRe.test(t)) {
				centerEl(el);
				return 'scrolled_to_heading';
			}
		}

		// 3. Fallback: scroll the main right-hand settings container (or page scrollingElement) down by ~75% viewport.
		const scrollTargets = [];
		const seen = new Set();
		const pushTarget = el => {
			if (!el || seen.has(el)) return;
			if (el.scrollHeight <= el.clientHeight + 24) return;
			const r = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
			// Skip left navigation sidebar (narrow column on the left).
			if (el !== document.scrollingElement && el !== document.documentElement && el !== document.body && r && r.right <= 320) {
				return;
			}
			seen.add(el);
			scrollTargets.push(el);
		};
		const candidates = Array.from(document.querySelectorAll('main, [role="main"], [role="dialog"], [data-testid*="security" i], [data-testid*="settings" i], div, section')).filter(el => {
			if (!isVisible(el)) return false;
			if (el.scrollHeight <= el.clientHeight + 24) return false;
			const st = window.getComputedStyle(el);
			return st && (st.overflowY === 'auto' || st.overflowY === 'scroll' || st.overflowY === 'overlay');
		});
		candidates.sort((a, b) => (b.clientWidth * b.clientHeight) - (a.clientWidth * a.clientHeight));
		for (const el of candidates) pushTarget(el);
		pushTarget(document.scrollingElement || document.documentElement);

		let moved = false;
		for (const el of scrollTargets) {
			const maxTop = Math.max(0, el.scrollHeight - el.clientHeight);
			if (el.scrollTop + 4 < maxTop) {
				const step = Math.max(360, Math.floor((el.clientHeight || window.innerHeight || 600) * 0.75));
				const nextTop = Math.min(maxTop, el.scrollTop + step);
				el.scrollTop = nextTop;
				moved = true;
				break;
			}
		}
		return moved ? 'scrolled_down' : 'at_bottom';
	})()`
	var result string
	err := sess.EvalJSON(ctx, js, &result)
	return result, err
}

// cdpClickMFAActionButton strictly clicks ONLY a button that passes isInMFAContext (Authenticator / 2FA row),
// preventing generic text matching from ever clicking unrelated Security sub-pages like "活动会话" (?view=sessions).
func cdpClickMFAActionButton(ctx context.Context, sess *cdpSession, enableMode bool) (bool, error) {
	modeJS := "false"
	if enableMode {
		modeJS = "true"
	}
	js := `(() => {` + jsMFAContextHelper + `
		const enableMode = ` + modeJS + `;
		const buttons = Array.from(document.querySelectorAll('button, [role="button"], a')).filter(isVisible);
		const target = buttons.find(b => {
			if (b.getAttribute('role') === 'switch') return false;
			if (!isInMFAContext(b, !enableMode)) return false;
			const raw = txtOf(b);
			const t = raw.toLowerCase();
			if (enableMode) {
				return b.getAttribute('data-testid') === 'mfa-enable-button' ||
					t === 'enable' || t === 'turn on' || t === 'set up' || t === 'add' || t === 'configure' ||
					t.includes('enable mfa') || t.includes('enable two-factor') || t.includes('enable multi-factor') ||
					t.includes('add authenticator') || t.includes('set up authenticator') ||
					raw.includes('开启两步验证') || raw.includes('添加验证器') || raw.includes('重新添加') || raw.includes('设置两步验证') ||
					raw === '开启' || raw === '启用' || raw === '添加' || raw === '设置';
			}
			return b.getAttribute('data-testid') === 'mfa-disable-button' ||
				t === 'turn off' || t === 'disable' || t === 'delete' || t === 'remove' ||
				t.includes('turn off mfa') || t.includes('disable mfa') || t.includes('delete mfa') || t.includes('remove mfa') ||
				t.includes('disable two-factor') || t.includes('disable multi-factor') || t.includes('remove authenticator') ||
				raw.includes('关闭两步验证') || raw.includes('删除两步验证') || raw.includes('移除验证器') || raw.includes('删除验证器') ||
				raw === '关闭' || raw === '停用' || raw === '删除' || raw === '移除' || raw === '解绑';
		});
		if (!target || isElementDisabled(target)) return false;
		target.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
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
			if (!el || el.disabled || String(el.getAttribute('aria-disabled') || '').toLowerCase() === 'true') return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden' || st.pointerEvents === 'none' || parseFloat(st.opacity || '1') < 0.25) return false;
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
		if (!root) return { hasDialog: false, clicked: false };
		const texts = %s.map(s => s.toLowerCase());
		const selectors = %s;
		const candidates = Array.from(root.querySelectorAll('button, input[type="submit"], [role="button"], [role="tab"], a')).filter(isVisible);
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
		if (!chosen) return { hasDialog: true, clicked: false };
		chosen.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
		if (typeof chosen.focus === 'function') chosen.focus();
		chosen.click();
		return { hasDialog: true, clicked: true };
	})()`, string(textsJSON), string(cssJSON))
	var res struct {
		HasDialog bool `json:"hasDialog"`
		Clicked   bool `json:"clicked"`
	}
	err := sess.EvalJSON(ctx, js, &res)
	if err == nil && res.Clicked {
		return true, nil
	}
	// If a dialog is already mounted on screen but the target button is not ready yet,
	// wait for the button instead of clicking unrelated elements outside the dialog.
	if err == nil && res.HasDialog {
		return false, nil
	}
	return cdpClickButton(ctx, sess, textMatches, cssSelectors)
}

// cdpDismissChatGPTPopups safely dismisses new-account onboarding, welcome, tips, promo, and cookie
// popups on chatgpt.com while strictly preserving the real Settings modal and any 2FA/MFA dialogs.
func cdpDismissChatGPTPopups(ctx context.Context, sess *cdpSession) (string, error) {
	js := `(() => {
		const isVisible = el => {
			if (!el || el.disabled) return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		const textOf = el => ((el.innerText || el.value || el.getAttribute('aria-label') || '')).trim();

		// Never touch Settings modal, user profile menu, or any MFA / Authenticator / Verification dialog.
		const protectedRe = /authenticator|two-?factor|multi-?factor|recovery code|authentication method|verification method|add account to app|enter verification code|验证器|两步验证|多因素|多重验证|身份验证方式|无法再使用此方式登录|设置身份验证器应用|将账户添加到应用中|输入验证码|Apple\s*密码|恢复代码|账号安全与登录|账户安全与登录|security\s*&\s*login/i;
		const isSettingsOrMFADialog = d => {
			const txt = (d.innerText || '').trim();
			if (protectedRe.test(txt)) return true;
			if (txt.length < 320 && ((/设置/.test(txt) && /退出登录|注销|帮助|升级/.test(txt)) || (/\bsettings\b/i.test(txt) && /\blog\s*out\b/i.test(txt)))) {
				return true;
			}
			const tabs = Array.from(d.querySelectorAll('[role="tab"], [role="tablist"], nav button')).filter(isVisible);
			if (tabs.length >= 3 && tabs.some(t => /^(general|security|account|data controls|personalization|常规|安全|安全与登录|账号|账户|账号安全与登录|数据控制|个性化)$/i.test(textOf(t)))) {
				return true;
			}
			return false;
		};

		const exactTexts = [
			'skip', 'skip for now', 'maybe later', 'maybe next time', 'not now', 'later', 'no thanks', 'no, thanks', 'dismiss', 'close',
			"okay, let's go", "ok, let's go", "let's go", 'got it', 'start chatting', 'continue without', 'continue to chatgpt', 'stay on free',
			'stay logged in', 'accept all', 'accept', 'reject non-essential', 'reject all', 'remind me later',
			'跳过', '跳过引导', '暂时跳过', '完成引导', '稍后再说', '稍后', '以后再说', '以后', '暂不', '暂不升级', '暂不需要', '不用了', '不了', '不了，谢谢', '不再提示',
			'关闭', '知道了', '我知道了', '好的', '好的，开始吧', '开始使用', '开始聊天', '开始体验', '继续免费使用', '全部接受', '接受全部', '同意'
		];
		const containsTexts = [
			'skip for now', 'maybe later', 'maybe next time', 'not now', 'no, thanks', 'remind me later', "let's go", 'got it', 'dismiss', 'accept all', 'stay on free',
			'暂时跳过', '跳过引导', '稍后再说', '以后再说', '暂不升级', '暂不需要', '不了，谢谢', '我知道了', '开始使用', '开始体验', '全部接受'
		];
		const closeSelectors = [
			'button[data-testid="close-button"]',
			'button[data-testid*="dismiss" i]',
			'button[data-testid*="skip" i]',
			'[data-testid="getting-started-close"]',
			'[data-testid="onboarding-skip"]',
			'button[aria-label="Close" i]',
			'button[aria-label="Dismiss" i]',
			'button[aria-label="关闭"]',
			'button[aria-label*="close" i]'
		];

		const findAndClickIn = root => {
			const btns = Array.from(root.querySelectorAll('button, [role="button"], a')).filter(isVisible);
			for (const want of exactTexts) {
				const hit = btns.find(b => textOf(b).toLowerCase() === want);
				if (hit) {
					hit.click();
					return textOf(hit) || want;
				}
			}
			for (const sel of closeSelectors) {
				const hit = Array.from(root.querySelectorAll(sel)).find(isVisible);
				if (hit) {
					hit.click();
					return textOf(hit) || hit.getAttribute('aria-label') || '关闭按钮';
				}
			}
			for (const want of containsTexts) {
				const hit = btns.find(b => {
					const t = textOf(b).toLowerCase();
					return t.length <= 32 && t.includes(want);
				});
				if (hit) {
					hit.click();
					return textOf(hit) || want;
				}
			}
			// Top-right icon-only close button (× / SVG) inside a blocking dialog.
			const dr = root.getBoundingClientRect();
			const topRightClose = btns.find(b => {
				const t = textOf(b);
				if (t && !/^[×✕✖xX]$/.test(t)) return false;
				const br = b.getBoundingClientRect();
				return br.width <= 48 && br.height <= 48 && br.top <= dr.top + 80 && br.right >= dr.right - 90;
			});
			if (topRightClose) {
				topRightClose.click();
				return '右上角关闭图标';
			}
			return '';
		};

		// 1. Inspect topmost visible blocking dialog/modal (non-Settings, non-MFA).
		const dialogs = Array.from(document.querySelectorAll('[role="dialog"], [role="alertdialog"], [data-testid*="onboarding" i], [data-testid*="welcome" i]')).filter(isVisible);
		for (let i = dialogs.length - 1; i >= 0; i--) {
			const d = dialogs[i];
			const hasNested = dialogs.some(other => other !== d && d.contains(other));
			if (hasNested) continue;
			if (isSettingsOrMFADialog(d)) continue;
			const clicked = findAndClickIn(d);
			if (clicked) return clicked;
			return '__ESCAPE__';
		}

		// 2. Inspect cookie/consent banners outside dialog roles.
		const banners = Array.from(document.querySelectorAll('[id*="cookie" i], [class*="cookie" i], [data-testid*="cookie" i], [aria-label*="cookie" i]')).filter(isVisible);
		for (const b of banners) {
			const clicked = findAndClickIn(b);
			if (clicked) return clicked;
		}
		return '';
	})()`

	var result string
	if err := sess.EvalJSON(ctx, js, &result); err != nil {
		return "", err
	}
	if result == "__ESCAPE__" {
		_ = sess.DispatchKeyInput(ctx, "Escape", "")
		return "ESC 关闭浮层", nil
	}
	return result, nil
}

// cdpClickSidebarProfileButton locates and scrolls to the bottom-left account/profile trigger
// (matching profile/user-menu data-testids, aria-labels, or bottom-left nav/aside coordinates)
// and dispatches a real trusted CDP mouse click so Radix UI dropdown menus open reliably.
func cdpClickSidebarProfileButton(ctx context.Context, sess *cdpSession) (bool, error) {
	var target struct {
		Found    bool    `json:"found"`
		UseMouse bool    `json:"useMouse"`
		X        float64 `json:"x"`
		Y        float64 `json:"y"`
	}
	js := `(() => {
		if (String(window.location.pathname || '').toLowerCase().startsWith('/settings')) return { found: false };
		const isVis = el => {
			if (!el || el.disabled) return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		let chosen = Array.from(document.querySelectorAll(
			'[data-testid="profile-button"], [data-testid="accounts-profile-button"], [data-testid*="profile" i], [data-testid*="user-menu" i], ' +
			'button[aria-label*="profile" i], button[aria-label*="account" i], button[aria-label*="个人资料"], button[aria-label*="账号"], button[aria-label*="账户"], ' +
			'[role="button"][aria-label*="profile" i], [role="button"][aria-label*="account" i], [role="button"][aria-label*="账号"], [role="button"][aria-label*="账户"]'
		)).find(isVis);
		if (!chosen) {
			const navBtns = Array.from(document.querySelectorAll(
				'nav button, nav [role="button"], nav [aria-haspopup="menu"], aside button, aside [role="button"], aside [aria-haspopup="menu"], [data-testid*="sidebar" i] button, [data-testid*="sidebar" i] [role="button"]'
			)).filter(isVis);
			let bestScore = -1;
			for (const b of navBtns) {
				const r = b.getBoundingClientRect();
				if (r.left < 320 && r.bottom >= window.innerHeight - 160) {
					const isTinyIcon = r.width <= 28 && r.height <= 28;
					const score = r.bottom + (isTinyIcon ? -80 : 0);
					if (score > bestScore) {
						bestScore = score;
						chosen = b;
					}
				}
			}
		}
		if (!chosen) return { found: false };
		chosen.scrollIntoView({ block: 'center', inline: 'center' });
		const r = chosen.getBoundingClientRect();
		const cx = r.left + r.width / 2;
		const cy = r.top + r.height / 2;
		const hit = document.elementFromPoint(cx, cy);
		const canMouse = cx > 0 && cy > 0 && hit && (chosen.contains(hit) || hit.contains(chosen));
		if (canMouse) {
			return { found: true, useMouse: true, x: cx, y: cy };
		}
		if (typeof chosen.focus === 'function') chosen.focus();
		chosen.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, cancelable: true, button: 0, pointerType: 'mouse' }));
		chosen.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true, button: 0 }));
		chosen.click();
		return { found: true, useMouse: false, x: cx, y: cy };
	})()`
	if err := sess.EvalJSON(ctx, js, &target); err != nil || !target.Found {
		return false, err
	}
	if target.UseMouse {
		if err := sess.DispatchMouseClick(ctx, target.X, target.Y); err != nil {
			return false, err
		}
	}
	return true, nil
}

// cdpClickMenuOrTab clicks a menu item or settings tab (supporting button, [role="menuitem"], [role="tab"], [role="button"], a)
// using a real trusted CDP mouse click when unobstructed so Radix UI menus and tabs respond immediately.
func cdpClickMenuOrTab(ctx context.Context, sess *cdpSession, textMatches []string) (bool, error) {
	textsJSON, _ := json.Marshal(textMatches)
	var target struct {
		Found    bool    `json:"found"`
		UseMouse bool    `json:"useMouse"`
		X        float64 `json:"x"`
		Y        float64 `json:"y"`
	}
	js := fmt.Sprintf(`(() => {
		const isVis = el => {
			if (!el || el.disabled) return false;
			const st = window.getComputedStyle(el);
			if (!st || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
			const r = el.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		const texts = %s.map(s => s.toLowerCase());
		const vetoRe = /活动会话|登录会话|安全历史|安全与健康|家长控制|受信任联系人|退出登录|全部登出|active\s*sessions?|login\s*sessions?|security\s*history|safety\s*&\s*health|log\s*out|sign\s*out/i;
		const candidates = Array.from(document.querySelectorAll('button, [role="menuitem"], [role="tab"], [role="button"], a')).filter(isVis);
		const textOf = el => ((el.innerText || el.value || el.getAttribute('aria-label') || '')).trim().toLowerCase();
		let chosen = null;
		for (const want of texts) {
			for (const el of candidates) {
				const t = textOf(el);
				if (t === want && !vetoRe.test(t)) { chosen = el; break; }
			}
			if (chosen) break;
		}
		if (!chosen) {
			for (const want of texts) {
				for (const el of candidates) {
					const t = textOf(el);
					if (t.length <= 24 && !vetoRe.test(t) && t.includes(want)) { chosen = el; break; }
				}
				if (chosen) break;
			}
		}
		if (!chosen) return { found: false };
		chosen.scrollIntoView({ block: 'center', inline: 'center' });
		const r = chosen.getBoundingClientRect();
		const cx = r.left + r.width / 2;
		const cy = r.top + r.height / 2;
		const hit = document.elementFromPoint(cx, cy);
		const canMouse = cx > 0 && cy > 0 && hit && (chosen.contains(hit) || hit.contains(chosen));
		if (canMouse) {
			return { found: true, useMouse: true, x: cx, y: cy };
		}
		if (typeof chosen.focus === 'function') chosen.focus();
		chosen.click();
		return { found: true, useMouse: false, x: cx, y: cy };
	})()`, string(textsJSON))
	if err := sess.EvalJSON(ctx, js, &target); err != nil || !target.Found {
		return false, err
	}
	if target.UseMouse {
		if err := sess.DispatchMouseClick(ctx, target.X, target.Y); err != nil {
			return false, err
		}
	}
	return true, nil
}

func cdpFillMFACodeInput(ctx context.Context, sess *cdpSession, code string) (bool, error) {
	selectors := []string{
		`input[name="code"]`,
		`input[autocomplete="one-time-code"]`,
		`input[inputmode="numeric"]`,
		`input[id*="code" i]`,
		`input[id*="otp" i]`,
		`input[data-testid*="mfa-code" i]`,
		`input[placeholder="000000"]`,
		`input[placeholder*="000"]`,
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
	// ChatGPT automatically redirects #settings/Security to /settings/security; treat both as equivalent.
	if (strings.EqualFold(ePath, "") && strings.EqualFold(eu.Fragment, "settings/Security")) ||
		strings.EqualFold(ePath, "/settings/security") {
		if strings.EqualFold(cPath, "/settings/security") {
			return true
		}
		if cPath == "" && strings.EqualFold(cu.Fragment, "settings/Security") {
			return true
		}
		return false
	}
	if cPath != ePath {
		return false
	}
	return strings.EqualFold(cu.Fragment, eu.Fragment)
}

var base32TokenRE = regexp.MustCompile(`^[A-Z2-7]{16,64}$`)

// runExtractAndRotateSingle ALWAYS starts with the official OpenAI Codex OAuth authorization URL
// (redirecting to http://localhost:1455/auth/callback to exchange real OAuth tokens and import into the gateway),
// and ONLY AFTER extraction succeeds reuses the same authenticated browser session to rotate 2FA in ChatGPT Security settings.
func (m *codexAutomationManager) runExtractAndRotateSingle(
	ctx context.Context,
	s *Server,
	ep codexAutomationEndpoints,
	job *codexJob,
	idx int,
	acc GPTAccountInput,
	req codexJobRequest,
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

	// Stage 1: Official Codex OAuth authorize in its own clean browser window -> capture callback & import.
	oauthSess, err := launchCDPSession(ctx, cdpLaunchOptions{
		Proxy:         req.Proxy,
		Headless:      req.Headless,
		CallbackMatch: "/auth/callback",
	})
	if err != nil {
		return err
	}
	job.setActiveSession(oauthSess)
	job.addLog(acc.Email, "独立浏览器窗口（授权阶段）已启动，打开 OpenAI Codex OAuth 授权页并自动捕获回调")
	oauthErr := m.performOAuthInSession(ctx, s, ep, oauthSess, job, idx, acc, req, false)
	job.clearActiveSession(oauthSess)
	oauthSess.Close()
	if oauthErr != nil {
		return oauthErr
	}

	// Stage 2: Open a brand-new independent browser window for ChatGPT login & Security 2FA rotation
	// (avoid reusing the OAuth callback window so ChatGPT SPA session state stays completely clean).
	job.setAccountState(idx, "running", "授权已完成，正在新开独立窗口登录并换绑 2FA", "", "running", "")
	job.addLog(acc.Email, "OAuth 提号与导入已完成，已关闭授权窗口，正在另开全新浏览器窗口登录 ChatGPT 更换 2FA")
	mfaSess, err := launchCDPSession(ctx, cdpLaunchOptions{
		Proxy:         req.Proxy,
		Headless:      req.Headless,
		CallbackMatch: "/auth/callback",
	})
	if err != nil {
		return fmt.Errorf("已提取配置并导入网关，但启动 2FA 换绑浏览器窗口失败: %w", err)
	}
	job.setActiveSession(mfaSess)
	defer func() {
		job.clearActiveSession(mfaSess)
		mfaSess.Close()
	}()

	if err := mfaSess.Navigate(ctx, ep.ChatGPTLoginURL); err != nil {
		return fmt.Errorf("已提取配置并导入网关，但打开 ChatGPT 登录页失败: %w", err)
	}
	if _, err := m.driveLoginLoop(ctx, s, ep, mfaSess, nil, job, idx, acc, req, "", true); err != nil {
		return fmt.Errorf("已提取配置并导入网关，但新窗口登录 ChatGPT 失败: %w", err)
	}
	job.setAccountState(idx, "running", "已登录 ChatGPT，正在进入安全设置换绑 2FA", "", "running", "")
	job.addLog(acc.Email, "新窗口已登录 ChatGPT，正在直达安全设置（/settings/security）更换 2FA")
	if err := mfaSess.Navigate(ctx, ep.ChatGPTSecurityURL); err != nil {
		return fmt.Errorf("已提取配置并导入网关，但打开安全设置失败: %w", err)
	}

	newSecret, recoveryCode, err := m.driveMFARotation(ctx, s, ep, mfaSess, job, idx, acc, req, oldSecret)
	if err != nil {
		return fmt.Errorf("已提取配置并导入网关，但更换 2FA 失败: %w", err)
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
	if job.Results[idx].Extracted != nil && req.IncludeSensitive {
		job.Results[idx].Extracted.TwoFactorSecret = newSecret
	}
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

	msg := "已确认 2FA 开启，请用户手动关闭页面"
	if vaultSaved != nil && *vaultSaved {
		msg = "已确认 2FA 开启（已同步至 GPT 2FA 管理），请用户手动关闭页面"
	}
	job.setAccountState(idx, "success", "已确认 2FA 开启", msg, "running", "")
	job.addLog(acc.Email, "已确认 2FA 开启，请用户手动关闭页面")
	return nil
}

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
	if _, err := m.driveLoginLoop(ctx, s, ep, sess, nil, job, idx, acc, req, "", true); err != nil {
		return fmt.Errorf("登录 ChatGPT 失败: %w", err)
	}
	job.addLog(acc.Email, "已登录 ChatGPT，正在进入安全设置（Security）")

	job.setAccountState(idx, "running", "进入安全设置页面", "", "running", "")
	if err := sess.Navigate(ctx, ep.ChatGPTSecurityURL); err != nil {
		return fmt.Errorf("打开安全设置失败: %w", err)
	}

	newSecret, recoveryCode, err := m.driveMFARotation(ctx, s, ep, sess, job, idx, acc, req, oldSecret)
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
	if !alsoExtract {
		msg := "已确认 2FA 开启，请用户手动关闭页面"
		if vaultSaved != nil && *vaultSaved {
			msg = "已确认 2FA 开启并已自动回写加密库，请用户手动关闭页面"
		}
		job.setAccountState(idx, "success", "已确认 2FA 开启", msg, "running", "")
		job.addLog(acc.Email, "已确认 2FA 开启，请用户手动关闭页面")
		return nil
	}
	accWithNew2FA := acc
	accWithNew2FA.TOTPSecret = newSecret
	job.addLog(acc.Email, "已确认 2FA 开启，正在同会话提取 Sub2API / Cockpit Tools 导入配置")
	return m.performOAuthInSession(ctx, s, ep, sess, job, idx, accWithNew2FA, req, true)
}

func (m *codexAutomationManager) driveMFARotation(
	ctx context.Context,
	s *Server,
	ep codexAutomationEndpoints,
	sess *cdpSession,
	job *codexJob,
	idx int,
	acc GPTAccountInput,
	req codexJobRequest,
	oldSecret string,
) (retSecret string, retRecovery string, retErr error) {
	disableClicked := false
	disableAttempts := 0
	lastDisableAttemptAt := time.Time{}
	confirmDisableAttempts := 0
	lastConfirmDisableAt := time.Time{}
	oldDisabledConfirmed := false
	enableAttempts := 0
	lastEnableAttemptAt := time.Time{}
	mfaScrollAttempts := 0
	lastMFAScrollAt := time.Time{}
	enrollIntroClicked := false
	enrollNextClicked := false
	revealAttempts := 0
	lastRevealAttemptAt := time.Time{}
	newSecret := ""
	newCodeSubmitted := false
	humanNotified := false
	oldDisableCodeSent := false
	capturedRecovery := ""
	verifyingFinalState := false
	var recheckDeadline time.Time
	loopStartedAt := time.Now()
	lastPopupDismissAt := time.Time{}
	lastSecurityTabClickAt := time.Time{}
	lastSettingsMenuClickAt := time.Time{}
	lastProfileClickAt := time.Time{}
	lastHashRetryAt := time.Time{}
	popupDismissCount := 0
	hashRetryCount := 0
	loginSyncAttempts := 0
	evalErrStreak := 0
	lastEvalErrLogAt := time.Time{}
	preserveLogged := false

	armWindowPreserve := func() {
		if sess == nil {
			return
		}
		sess.SetPreserveWindow(true)
		if !preserveLogged {
			preserveLogged = true
			if sess.PreservesWindow() {
				job.addLog(acc.Email, "已开启防锁号与窗口保留保护：换绑全程及确认新 2FA 生效后均默认保留已登录浏览器窗口，供您手动核验后关闭")
			}
		}
	}
	// Always keep visible (non-headless) 2FA windows open by default so the user can inspect
	// the live Security page and close it manually.
	armWindowPreserve()
	defer func() {
		if retErr == nil {
			return
		}
		if sess != nil && sess.PreservesWindow() {
			msg := "【防锁号保护已触发】旧 2FA 可能已移除且新 2FA 尚未确认生效，已为您原样保留当前已登录浏览器窗口（未关闭、未登出），请直接在该窗口中手动完成新 2FA 绑定"
			job.addLog(acc.Email, msg)
			retErr = fmt.Errorf("%w（已原样保留已登录浏览器窗口，请在窗口中直接补绑新 2FA）", retErr)
		}
	}()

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
			evalErrStreak++
			if evalErrStreak >= 4 && (lastEvalErrLogAt.IsZero() || time.Since(lastEvalErrLogAt) >= 5*time.Second) {
				lastEvalErrLogAt = time.Now()
				job.addLog(acc.Email, "安全设置页状态检测暂时异常，正在重试: "+sanitizeUpstreamMessage(evalErr.Error(), acc.Password, oldSecret, newSecret))
			}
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
		evalErrStreak = 0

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

		// If we had to navigate back to Security settings from a separate completion page (non-SPA legacy flow),
		// finish immediately once back on the Security page with MFA enabled.
		if verifyingFinalState {
			if time.Now().After(recheckDeadline) {
				return "", "", recheckTimeoutErr()
			}
			onSecurityDoc := st.URL != "" && st.URL != "about:blank" &&
				isTrustedAutomationURL(st.URL, ep) && matchesSecurityEndpoint(st.URL, ep.ChatGPTSecurityURL) &&
				st.ReadyState == "complete"
			if onSecurityDoc {
				if st.IsSecurityPage && st.HasDisableButton && !st.HasEnableButton &&
					!st.HasCodeInput && !st.HasEnrollModal && st.ErrorText == "" &&
					(!st.HasMFASwitch || st.MFASwitchOn) {
					_, _ = cdpScrollSecurityPageToMFAWithSettle(ctx, sess, true)
					return newSecret, capturedRecovery, nil
				}
				if st.IsSecurityPage && st.HasEnableButton && !st.HasDisableButton {
					if oldDisabledConfirmed {
						return "", "", errors.New("旧 2FA 已关闭，但当前安全页显示新 2FA 未开启（已保留当前窗口，请直接手动补绑）")
					}
					return "", "", errors.New("当前安全页显示新 2FA 未开启，未报告成功")
				}
				if st.IsSecurityPage && !st.HasDisableButton && !st.HasEnableButton && !st.HasCodeInput && !st.HasEnrollModal &&
					(lastMFAScrollAt.IsZero() || time.Since(lastMFAScrollAt) >= 250*time.Millisecond) {
					lastMFAScrollAt = time.Now()
					_, _ = cdpScrollSecurityPageToMFA(ctx, sess)
				}
			}
			if st.URL != "" && st.URL != "about:blank" && isTrustedAutomationURL(st.URL, ep) && st.ReadyState == "complete" && !st.IsSecurityPage {
				if popupDismissCount < 16 && (lastPopupDismissAt.IsZero() || time.Since(lastPopupDismissAt) > 150*time.Millisecond) {
					if dismissedLabel, dErr := cdpDismissChatGPTPopups(ctx, sess); dErr == nil && dismissedLabel != "" {
						popupDismissCount++
						lastPopupDismissAt = time.Now()
					}
				}
				if st.HasSecurityTab && (lastSecurityTabClickAt.IsZero() || time.Since(lastSecurityTabClickAt) > 600*time.Millisecond) {
					lastSecurityTabClickAt = time.Now()
					_, _ = cdpClickMenuOrTab(ctx, sess, []string{"账号安全与登录", "账户安全与登录", "安全与登录", "security & login", "security", "安全设置", "安全"})
				} else if st.HasSettingsMenuItem && (lastSettingsMenuClickAt.IsZero() || time.Since(lastSettingsMenuClickAt) > 600*time.Millisecond) {
					lastSettingsMenuClickAt = time.Now()
					_, _ = cdpClickMenuOrTab(ctx, sess, []string{"设置", "settings"})
				} else if st.HasProfileButton && (lastProfileClickAt.IsZero() || time.Since(lastProfileClickAt) > 800*time.Millisecond) {
					lastProfileClickAt = time.Now()
					_, _ = cdpClickSidebarProfileButton(ctx, sess)
				}
			}
			waitDur := 120 * time.Millisecond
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
					job.addLog(acc.Email, "已静默提取到新的 Base32 2FA 密钥，准备生成新 6 位验证码")
				}
			}
		}

		// Completion check after submitting new TOTP:
		// Once the verification modal closes with no error and the Security page shows the Authenticator
		// switch is ON, finish immediately and stay right on that page for the user to close manually.
		if newCodeSubmitted && st.ErrorText == "" && !st.HasCodeInput && !st.HasEnrollModal {
			if st.RecoveryCode != "" && capturedRecovery == "" {
				capturedRecovery = st.RecoveryCode
			}
			if st.HasDoneButton {
				_, _ = cdpClickDialogButton(ctx, sess, []string{"done", "finish", "i have saved", "完成", "已保存"}, []string{`[data-testid="mfa-done-button"]`})
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(150 * time.Millisecond):
				}
				continue
			}
			if st.IsSecurityPage && st.HasDisableButton && !st.HasEnableButton && (!st.HasMFASwitch || st.MFASwitchOn) {
				_, _ = cdpScrollSecurityPageToMFAWithSettle(ctx, sess, true)
				return newSecret, capturedRecovery, nil
			}
			// Legacy non-SPA fallback: if submitting code navigated away from the Security page, return directly.
			if !st.IsSecurityPage && (capturedRecovery != "" || !st.HasEnableButton) {
				verifyingFinalState = true
				recheckDeadline = time.Now().Add(20 * time.Second)
				job.setAccountState(idx, "running", "返回安全页确认 2FA 开启状态", "", "running", "")
				navCtx, navCancel := context.WithDeadline(ctx, recheckDeadline)
				navErr := sess.Navigate(navCtx, ep.ChatGPTSecurityURL)
				navCancel()
				if navErr != nil {
					if errors.Is(navErr, context.DeadlineExceeded) || time.Now().After(recheckDeadline) {
						return "", "", recheckTimeoutErr()
					}
					return "", "", fmt.Errorf("无法返回安全设置以确认新 2FA 生效: %w", navErr)
				}
				waitDur := 150 * time.Millisecond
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

		// Step -1: If ChatGPT redirected to /auth/login?next=... or auth.openai.com (common after OAuth-only extraction
		// or step-up re-authentication), complete the ChatGPT login automatically and return to Security settings.
		if !verifyingFinalState && st.IsLoginPage && s != nil && loginSyncAttempts < 3 {
			loginSyncAttempts++
			job.setAccountState(idx, "running", "自动同步登录 ChatGPT 网页端", "", "running", "")
			job.addLog(acc.Email, fmt.Sprintf("检测到 ChatGPT 跳转到登录页（%s），正在自动完成登录并回到安全设置（第 %d 次）", sanitizeLogURL(st.URL), loginSyncAttempts))
			if _, err := m.driveLoginLoop(ctx, s, ep, sess, nil, job, idx, acc, req, "", true); err != nil {
				return "", "", fmt.Errorf("同步登录 ChatGPT 失败: %w", err)
			}
			job.setAccountState(idx, "running", "登录完成，进入安全设置换绑 2FA", "", "running", "")
			job.addLog(acc.Email, "ChatGPT 登录已完成，正在直达安全设置（/settings/security）")
			if err := sess.Navigate(ctx, ep.ChatGPTSecurityURL); err != nil {
				return "", "", fmt.Errorf("登录后打开安全设置失败: %w", err)
			}
			loopStartedAt = time.Now()
			lastSecurityTabClickAt = time.Time{}
			lastSettingsMenuClickAt = time.Time{}
			lastProfileClickAt = time.Time{}
			lastHashRetryAt = time.Time{}
			hashRetryCount = 0
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(180 * time.Millisecond):
				continue
			}
		}

		// Step 0: Immediately dismiss any new-account onboarding / welcome / promo / cookie popups on entry,
		// then directly enter Settings -> Security (via bottom-left profile avatar if /settings/security did not auto-open).
		if st.IsSecuritySubView && (lastSecurityTabClickAt.IsZero() || time.Since(lastSecurityTabClickAt) > 600*time.Millisecond) {
			lastSecurityTabClickAt = time.Now()
			job.addLog(acc.Email, "检测到进入安全子页面（如活动会话），正在返回「账户安全与登录」主页")
			clickedBack, _ := cdpClickMenuOrTab(ctx, sess, []string{"返回", "back", "账户安全与登录", "账号安全与登录", "安全与登录", "security & login", "security"})
			if !clickedBack {
				_ = sess.Navigate(ctx, ep.ChatGPTSecurityURL)
			}
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(180 * time.Millisecond):
				continue
			}
		}
		if !st.IsSecurityPage && !st.HasDisableButton && !st.HasEnableButton && !st.HasCodeInput && !st.HasEnrollModal && !disableClicked && enableAttempts == 0 {
			if popupDismissCount < 16 && (lastPopupDismissAt.IsZero() || time.Since(lastPopupDismissAt) > 150*time.Millisecond) {
				if dismissedLabel, dErr := cdpDismissChatGPTPopups(ctx, sess); dErr == nil && dismissedLabel != "" {
					popupDismissCount++
					lastPopupDismissAt = time.Now()
					job.addLog(acc.Email, fmt.Sprintf("已自动关闭新账号引导/提示弹窗（%s），继续进入安全设置", dismissedLabel))
					select {
					case <-ctx.Done():
						return "", "", ctx.Err()
					case <-time.After(100 * time.Millisecond):
						continue
					}
				}
			}
			if st.HasSecurityTab && (lastSecurityTabClickAt.IsZero() || time.Since(lastSecurityTabClickAt) > 600*time.Millisecond) {
				lastSecurityTabClickAt = time.Now()
				job.addLog(acc.Email, "正在切换到「安全与登录」设置页")
				_, _ = cdpClickMenuOrTab(ctx, sess, []string{"账号安全与登录", "账户安全与登录", "安全与登录", "security & login", "security", "安全设置", "安全"})
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(120 * time.Millisecond):
					continue
				}
			}
			if st.HasSettingsMenuItem && (lastSettingsMenuClickAt.IsZero() || time.Since(lastSettingsMenuClickAt) > 600*time.Millisecond) {
				lastSettingsMenuClickAt = time.Now()
				job.addLog(acc.Email, "正在点击「设置」")
				_, _ = cdpClickMenuOrTab(ctx, sess, []string{"设置", "settings"})
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(120 * time.Millisecond):
					continue
				}
			}
			if st.HasProfileButton && time.Since(loopStartedAt) >= 150*time.Millisecond && (lastProfileClickAt.IsZero() || time.Since(lastProfileClickAt) > 800*time.Millisecond) {
				lastProfileClickAt = time.Now()
				job.addLog(acc.Email, "正在点击左下角账号头像进入「设置」")
				_, _ = cdpClickSidebarProfileButton(ctx, sess)
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(120 * time.Millisecond):
					continue
				}
			}
			// Only fall back to navigating to ChatGPTSecurityURL when neither Settings nor sidebar profile button is mounted yet.
			if !st.HasProfileButton && !st.HasSecurityTab && !st.HasSettingsMenuItem && hashRetryCount < 2 && time.Since(loopStartedAt) > 1000*time.Millisecond && (lastHashRetryAt.IsZero() || time.Since(lastHashRetryAt) > 1200*time.Millisecond) {
				hashRetryCount++
				lastHashRetryAt = time.Now()
				job.addLog(acc.Email, "正在重新定位到安全设置页（/settings/security）")
				if !matchesSecurityEndpoint(st.URL, ep.ChatGPTSecurityURL) {
					_ = sess.Navigate(ctx, ep.ChatGPTSecurityURL)
				} else {
					_ = sess.EvalJSON(ctx, `(() => { if (location.hash !== '#settings/Security') { location.hash = '#settings/Security'; } return true; })()`, nil)
				}
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(220 * time.Millisecond):
					continue
				}
			}
		}

		// Step 0.5: On ChatGPT's /settings/security page, top cards like "安全建议" (Security recommendations)
		// often push "多因素身份验证 (MFA)" / "身份验证器应用" below the initial viewport.
		// Automatically scroll down to reveal and center the MFA toggle BEFORE attempting to click it.
		if st.IsSecurityPage && !st.HasEnrollModal && !st.HasConfirmDisable && !st.HasCodeInput && newSecret == "" && !newCodeSubmitted {
			needScrollReveal := !st.HasMFASwitch && !st.HasDisableButton && !st.HasEnableButton
			needScrollIntoView := (st.HasMFASwitch || st.HasDisableButton || st.HasEnableButton) && !st.MFASwitchInView
			if (needScrollReveal || needScrollIntoView) && mfaScrollAttempts < 10 && (lastMFAScrollAt.IsZero() || time.Since(lastMFAScrollAt) >= 450*time.Millisecond) {
				mfaScrollAttempts++
				lastMFAScrollAt = time.Now()
				scrollRes, scrollErr := cdpScrollSecurityPageToMFA(ctx, sess)
				if scrollErr == nil && scrollRes != "" && scrollRes != "at_bottom" {
					if mfaScrollAttempts == 1 {
						if st.HasSecurityRecs {
							job.addLog(acc.Email, "检测到安全页上方存在「安全建议」卡片遮挡首屏，已自动向下滚动定位到「多因素身份验证 (MFA)」区域")
						} else {
							job.addLog(acc.Email, "正在自动向下滚动安全设置页，定位「多因素身份验证 (MFA)」开关区域")
						}
					}
					select {
					case <-ctx.Done():
						return "", "", ctx.Err()
					case <-time.After(280 * time.Millisecond):
						continue
					}
				}
			}
		}

		// Step A: If old MFA is enabled, toggle Authenticator app switch OFF (or click Disable/Remove) on the same page.
		// Wait until the switch is accurately in viewport and interactive before clicking; never spam clicks.
		if st.HasDisableButton && !oldDisabledConfirmed && !st.HasConfirmDisable && !st.HasCodeInput && !st.HasEnrollModal &&
			newSecret == "" && !newCodeSubmitted &&
			(!st.HasMFASwitch || st.MFASwitchInView || mfaScrollAttempts >= 2) &&
			disableAttempts < 3 && (disableAttempts == 0 || time.Since(lastDisableAttemptAt) >= 2000*time.Millisecond) {
			var toggled bool
			if st.HasMFASwitch && st.MFASwitchOn {
				toggled, _ = cdpToggleMFASwitch(ctx, sess, true)
			} else {
				toggled, _ = cdpClickMFAActionButton(ctx, sess, false)
			}
			if toggled {
				disableClicked = true
				disableAttempts++
				lastDisableAttemptAt = time.Now()
				armWindowPreserve()
				job.setAccountState(idx, "running", "关闭旧的 Authenticator app 开关", "", "running", "")
				if st.HasMFASwitch && st.MFASwitchOn {
					job.addLog(acc.Email, fmt.Sprintf("检测到 Authenticator app 已开启，正在关闭开关以移除旧验证器（第 %d 次）", disableAttempts))
				} else {
					job.addLog(acc.Email, fmt.Sprintf("检测到已开启 2FA，正在当前安全页直接删除旧验证器（第 %d 次）", disableAttempts))
				}
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(400 * time.Millisecond):
					continue
				}
			}
		}

		// Confirm "要移除身份验证方式吗?" / "移除验证器应用" modal (and fill old TOTP only if prompted).
		if (disableClicked || st.HasConfirmDisable) && enableAttempts == 0 && newSecret == "" {
			if st.HasCodeInput && oldSecret != "" && !oldDisableCodeSent {
				code, err := job.nextTOTPCode(ctx, oldSecret)
				if err != nil {
					return "", "", fmt.Errorf("生成旧 2FA 验证码失败: %w", err)
				}
				ok, _ := cdpFillMFACodeInput(ctx, sess, code)
				if ok {
					oldDisableCodeSent = true
					job.addLog(acc.Email, "已填写新时间窗的旧 2FA 验证码以确认移除")
				}
			}
			if st.HasConfirmDisable && confirmDisableAttempts < 3 && (confirmDisableAttempts == 0 || time.Since(lastConfirmDisableAt) >= 1800*time.Millisecond) {
				clicked, _ := cdpClickDialogButton(ctx, sess, []string{"confirm delete", "yes, delete", "yes, remove", "confirm disable", "yes, turn off", "remove authenticator", "确认移除", "确认删除", "确认关闭", "确认停用", "移除", "删除", "remove", "delete", "confirm", "确认"}, []string{`[data-testid="mfa-confirm-disable"]`, `button[type="submit"]`})
				if clicked {
					disableClicked = true
					armWindowPreserve()
					confirmDisableAttempts++
					lastConfirmDisableAt = time.Now()
					job.addLog(acc.Email, fmt.Sprintf("检测到移除身份验证方式确认弹窗，已点击「移除」（第 %d 次）", confirmDisableAttempts))
					select {
					case <-ctx.Done():
						return "", "", ctx.Err()
					case <-time.After(420 * time.Millisecond):
						continue
					}
				}
			}
		}

		// Step B: Turn Authenticator app switch back ON (or click Enable/Add) on the SAME page once ready.
		if st.HasEnableButton && newSecret == "" && !st.HasConfirmDisable && !st.HasEnrollModal && !st.HasCodeInput &&
			(!st.HasMFASwitch || st.MFASwitchInView || mfaScrollAttempts >= 2) &&
			enableAttempts < 3 && (enableAttempts == 0 || time.Since(lastEnableAttemptAt) >= 2000*time.Millisecond) {
			var toggled bool
			if st.HasMFASwitch && !st.MFASwitchOn {
				toggled, _ = cdpToggleMFASwitch(ctx, sess, false)
			} else {
				toggled, _ = cdpClickMFAActionButton(ctx, sess, true)
			}
			if toggled {
				enableAttempts++
				lastEnableAttemptAt = time.Now()
				oldDisabledConfirmed = true
				armWindowPreserve()
				job.setAccountState(idx, "running", "立即重新开启新 2FA", "", "running", "")
				if st.HasMFASwitch && !st.MFASwitchOn {
					job.addLog(acc.Email, fmt.Sprintf("旧验证器已移除，正在当前页重新打开 Authenticator app 开关（第 %d 次）", enableAttempts))
				} else {
					job.addLog(acc.Email, fmt.Sprintf("旧 2FA 已删除，正在当前页重新添加新 2FA 验证器（第 %d 次）", enableAttempts))
				}
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(420 * time.Millisecond):
					continue
				}
			}
		}

		// Step C1 (图一「设置身份验证器应用」): Click "继续" once the intro dialog button is mounted and clickable.
		if st.HasEnrollIntroBtn && !enrollIntroClicked && newSecret == "" {
			clicked, _ := cdpClickDialogButton(ctx, sess, []string{"继续", "continue", "next", "下一步"}, []string{`button[type="submit"]`})
			if clicked {
				enrollIntroClicked = true
				job.setAccountState(idx, "running", "点击「继续」进入添加账户页", "", "running", "")
				job.addLog(acc.Email, "检测到「设置身份验证器应用」引导弹窗，已点击「继续」")
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(350 * time.Millisecond):
					continue
				}
			}
		}

		// Step C2 (图二「将账户添加到应用中」): Switch from QR code tab to "密钥" / manual setup key tab once ready.
		if st.HasRevealSecretBtn && newSecret == "" && revealAttempts < 3 && (revealAttempts == 0 || time.Since(lastRevealAttemptAt) >= 1600*time.Millisecond) {
			clicked, _ := cdpClickDialogButton(ctx, sess, []string{"密钥", "key", "setup key", "trouble scanning", "can't scan", "enter code manually", "enter key manually", "enter setup key", "use setup key", "show key", "无法扫描", "无法扫码", "手动输入", "手动设置", "改用密钥", "获取密钥", "显示密钥", "查看密钥", "使用密钥"}, []string{`[data-testid="mfa-reveal-secret"]`})
			if clicked {
				revealAttempts++
				lastRevealAttemptAt = time.Now()
				job.setAccountState(idx, "running", "切换到「密钥」读取新 2FA Seed", "", "running", "")
				job.addLog(acc.Email, fmt.Sprintf("已点击「密钥」切换获取新 2FA 密钥（第 %d 次）", revealAttempts))
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(350 * time.Millisecond):
					continue
				}
			}
		}

		// Step C3 (图三拿到新密钥后点「继续」): Advance from setup key display screen to the 6-digit code input screen.
		if newSecret != "" && st.HasEnrollNextBtn && !st.HasCodeInput && !enrollNextClicked {
			clicked, _ := cdpClickDialogButton(ctx, sess, []string{"继续", "continue", "next", "下一步"}, []string{`button[type="submit"]`})
			if clicked {
				enrollNextClicked = true
				job.setAccountState(idx, "running", "已静默提取密钥，点击「继续」填写验证码", "", "running", "")
				job.addLog(acc.Email, "已提取新 2FA 密钥，已点击「继续」进入 6 位验证码回填页")
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(350 * time.Millisecond):
					continue
				}
			}
		}

		// Step D (图四「输入验证码」): Silently generate 6-digit TOTP from newSecret, fill into 000000 input, and click 继续.
		if newSecret != "" && st.HasCodeInput && !newCodeSubmitted {
			job.setAccountState(idx, "running", "静默生成并回填新 6 位 2FA 验证码", "", "running", "")
			code, err := job.nextTOTPCode(ctx, newSecret)
			if err != nil {
				return "", "", fmt.Errorf("生成新 2FA 验证码失败: %w", err)
			}
			ok, err := cdpFillMFACodeInput(ctx, sess, code)
			if err == nil && ok {
				clicked, _ := cdpClickDialogButton(ctx, sess, []string{"继续", "verify", "continue", "enable", "confirm", "submit", "验证", "确认", "绑定"}, []string{`button[type="submit"]`})
				if clicked {
					newCodeSubmitted = true
					job.addLog(acc.Email, "已后台静默生成新 6 位 2FA 验证码并回填点击「继续」提交")
					select {
					case <-ctx.Done():
						return "", "", ctx.Err()
					case <-time.After(420 * time.Millisecond):
						continue
					}
				}
			}
		}

		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(220 * time.Millisecond):
		}
	}
}
