package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var codexUpstreamUsageURL = "https://chatgpt.com/backend-api/wham/usage"

const sub2ScheduledTestsSchema = `
CREATE TABLE IF NOT EXISTS account_scheduled_tests (
  id BIGSERIAL PRIMARY KEY,
  account_id BIGINT NOT NULL REFERENCES subscription_accounts(id) ON DELETE CASCADE,
  model_id TEXT NOT NULL DEFAULT 'gpt-5.4',
  cron_expression TEXT NOT NULL DEFAULT '*/30 * * * *',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  max_results INT NOT NULL DEFAULT 50,
  auto_recover BOOLEAN NOT NULL DEFAULT FALSE,
  last_run_at TIMESTAMPTZ,
  last_status TEXT NOT NULL DEFAULT '',
  last_latency_ms BIGINT NOT NULL DEFAULT 0,
  last_message TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_account_scheduled_tests_account ON account_scheduled_tests(account_id);

CREATE TABLE IF NOT EXISTS account_scheduled_test_results (
  id BIGSERIAL PRIMARY KEY,
  plan_id BIGINT NOT NULL REFERENCES account_scheduled_tests(id) ON DELETE CASCADE,
  account_id BIGINT NOT NULL REFERENCES subscription_accounts(id) ON DELETE CASCADE,
  model_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'failed',
  latency_ms BIGINT NOT NULL DEFAULT 0,
  message TEXT NOT NULL DEFAULT '',
  recovered BOOLEAN NOT NULL DEFAULT FALSE,
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_account_scheduled_test_results_plan ON account_scheduled_test_results(plan_id, id DESC);
`

type sub2AccountUsageWindow struct {
	FiveHourUsedPercent       *float64               `json:"five_hour_used_percent,omitempty"`
	FiveHourResetAt           *string                `json:"five_hour_reset_at,omitempty"`
	FiveHourStats             *sub2AccountTodayStats `json:"five_hour_stats,omitempty"`
	SevenDayUsedPercent       *float64               `json:"seven_day_used_percent,omitempty"`
	SevenDayResetAt           *string                `json:"seven_day_reset_at,omitempty"`
	SevenDayStats             *sub2AccountTodayStats `json:"seven_day_stats,omitempty"`
	UpdatedAt                 *string                `json:"updated_at,omitempty"`
	CreditsBalance            string                 `json:"credits_balance,omitempty"`
	CreditsUnlimited          bool                   `json:"credits_unlimited,omitempty"`
	SubscriptionExpiresAt     *string                `json:"subscription_expires_at,omitempty"`
	SubscriptionExpiresAtUnix *int64                 `json:"subscription_expires_at_unix,omitempty"`
}

type sub2ScheduledTestPlan struct {
	ID             int64   `json:"id"`
	AccountID      int64   `json:"account_id"`
	ModelID        string  `json:"model_id"`
	CronExpression string  `json:"cron_expression"`
	Enabled        bool    `json:"enabled"`
	MaxResults     int     `json:"max_results"`
	AutoRecover    bool    `json:"auto_recover"`
	LastRunAt      *string `json:"last_run_at,omitempty"`
	LastStatus     string  `json:"last_status"`
	LastLatencyMs  int64   `json:"last_latency_ms"`
	LastMessage    string  `json:"last_message"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
}

type sub2ScheduledTestResult struct {
	ID         int64  `json:"id"`
	PlanID     int64  `json:"plan_id"`
	AccountID  int64  `json:"account_id"`
	ModelID    string `json:"model_id"`
	Status     string `json:"status"`
	LatencyMs  int64  `json:"latency_ms"`
	Message    string `json:"message"`
	Recovered  bool   `json:"recovered"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
}

type codexWhamWindow struct {
	UsedPercent        float64 `json:"used_percent"`
	LimitWindowSeconds int64   `json:"limit_window_seconds"`
	ResetAfterSeconds  int64   `json:"reset_after_seconds"`
	ResetAt            int64   `json:"reset_at"`
}

type codexWhamUsagePayload struct {
	PlanType  string `json:"plan_type"`
	RateLimit *struct {
		Allowed         bool             `json:"allowed"`
		LimitReached    bool             `json:"limit_reached"`
		PrimaryWindow   *codexWhamWindow `json:"primary_window"`
		SecondaryWindow *codexWhamWindow `json:"secondary_window"`
	} `json:"rate_limit"`
	Credits *struct {
		HasCredits bool    `json:"has_credits"`
		Unlimited  bool    `json:"unlimited"`
		Balance    *string `json:"balance"`
	} `json:"credits"`
}

func (s *Server) persistCodexUsageSnapshot(
	ctx context.Context,
	accountID int64,
	fiveHourPct *float64,
	fiveHourReset *time.Time,
	sevenDayPct *float64,
	sevenDayReset *time.Time,
	planType string,
	creditsBalance *string,
	creditsUnlimited *bool,
	subscriptionExpiresAt *time.Time,
) {
	if accountID <= 0 || s == nil || s.store == nil || s.store.pool == nil {
		return
	}
	sets := []string{"codex_usage_updated_at = now()", "updated_at = now()"}
	args := []any{accountID}
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if fiveHourPct != nil {
		v := math.Max(0, math.Min(100, *fiveHourPct))
		sets = append(sets, "codex_5h_used_percent = "+addArg(v))
	}
	if fiveHourReset != nil {
		sets = append(sets, "codex_5h_reset_at = "+addArg(*fiveHourReset))
	}
	if sevenDayPct != nil {
		v := math.Max(0, math.Min(100, *sevenDayPct))
		sets = append(sets, "codex_7d_used_percent = "+addArg(v))
	}
	if sevenDayReset != nil {
		sets = append(sets, "codex_7d_reset_at = "+addArg(*sevenDayReset))
	}
	if strings.TrimSpace(planType) != "" {
		sets = append(sets, "plan_type = "+addArg(strings.TrimSpace(planType)))
	}
	if creditsBalance != nil {
		sets = append(sets, "codex_credits_balance = "+addArg(strings.TrimSpace(*creditsBalance)))
	}
	if creditsUnlimited != nil {
		sets = append(sets, "codex_credits_unlimited = "+addArg(*creditsUnlimited))
	}
	if subscriptionExpiresAt != nil {
		sets = append(sets, "codex_subscription_expires_at = "+addArg(subscriptionExpiresAt.UTC()))
	}
	_, _ = s.store.pool.Exec(ctx, `UPDATE subscription_accounts SET `+strings.Join(sets, ", ")+` WHERE id=$1`, args...)
}

// captureCodexRateLimitHeaders parses x-codex-primary-* / x-codex-secondary-* response headers
// from live Codex upstream responses and updates the account's 5h/7d quota bars automatically.
func (s *Server) captureCodexRateLimitHeaders(accountID int64, headers http.Header) {
	if s == nil || accountID <= 0 || headers == nil {
		return
	}
	parsePct := func(keys ...string) *float64 {
		for _, k := range keys {
			raw := strings.TrimSpace(headers.Get(k))
			if raw == "" {
				continue
			}
			if f, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return &f
			}
		}
		return nil
	}
	parseReset := func(keys ...string) *time.Time {
		for _, k := range keys {
			raw := strings.TrimSpace(headers.Get(k))
			if raw == "" {
				continue
			}
			if sec, err := strconv.ParseInt(raw, 10, 64); err == nil && sec > 0 {
				t := time.Now().Add(time.Duration(sec) * time.Second).UTC()
				return &t
			}
		}
		return nil
	}
	p5 := parsePct("x-codex-primary-used-percent")
	r5 := parseReset("x-codex-primary-reset-after-seconds")
	p7 := parsePct("x-codex-secondary-used-percent")
	r7 := parseReset("x-codex-secondary-reset-after-seconds")
	if p5 == nil && p7 == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.persistCodexUsageSnapshot(ctx, accountID, p5, r5, p7, r7, "", nil, nil, nil)
	}()
}

func (s *Server) refreshCodexAccountUsage(ctx context.Context, accountID int64) (*sub2AccountUsageWindow, error) {
	provider, _, cred, proxyID, err := s.resolveValidAccountCredential(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if provider != codexProtocol {
		return nil, errors.New("仅 OpenAI / Codex 订阅账号支持额度窗口探测")
	}
	client, cleanup, err := s.httpClientForAccountProxy(ctx, proxyID, 15*time.Second)
	if err != nil {
		return nil, fmt.Errorf("代理客户端初始化失败: %w", err)
	}
	defer cleanup()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, codexUpstreamUsageURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cred.AccessToken)
	if strings.TrimSpace(cred.AccountID) != "" {
		req.Header.Set("ChatGPT-Account-Id", strings.TrimSpace(cred.AccountID))
	}
	clientVer := resolveCodexModelsClientVersion(ctx)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Originator", codexModelsOriginator)
	req.Header.Set("User-Agent", codexModelsUserAgentForVersion(clientVer))
	req.Header.Set("Version", clientVer)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求额度接口失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 160 {
			msg = msg[:160] + "..."
		}
		return nil, fmt.Errorf("上游返回 HTTP %d: %s", resp.StatusCode, msg)
	}

	var payload codexWhamUsagePayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("解析额度响应失败: %w", err)
	}

	var (
		p5, p7 *float64
		r5, r7 *time.Time
		balPtr *string
		unlim  *bool
	)
	now := time.Now().UTC()
	extractWindow := func(w *codexWhamWindow) (*float64, *time.Time) {
		if w == nil {
			return nil, nil
		}
		v := w.UsedPercent
		var rt *time.Time
		if w.ResetAt > 0 {
			t := time.Unix(w.ResetAt, 0).UTC()
			rt = &t
		} else if w.ResetAfterSeconds > 0 {
			t := now.Add(time.Duration(w.ResetAfterSeconds) * time.Second).UTC()
			rt = &t
		}
		return &v, rt
	}
	if payload.RateLimit != nil {
		p5, r5 = extractWindow(payload.RateLimit.PrimaryWindow)
		p7, r7 = extractWindow(payload.RateLimit.SecondaryWindow)
	}
	if payload.Credits != nil {
		u := payload.Credits.Unlimited
		unlim = &u
		if payload.Credits.Balance != nil {
			b := strings.TrimSpace(*payload.Credits.Balance)
			balPtr = &b
		}
	}

	var subExpiresAt *time.Time
	resolvedPlan := strings.TrimSpace(payload.PlanType)
	claims := parseCodexJWTClaims(cred.AccessToken)
	idClaims := parseCodexJWTClaims(cred.IDToken)
	accID := firstNonEmpty(cred.AccountID, claims.AccountID, idClaims.AccountID)
	if accID != "" {
		if subReq, subErr := codexBackendRequest(ctx, http.MethodGet, "/subscriptions?account_id="+url.QueryEscape(accID), nil, cred.AccessToken, accID, clientVer); subErr == nil {
			if subResp, doErr := client.Do(subReq); doErr == nil {
				subBody, _ := io.ReadAll(io.LimitReader(subResp.Body, 256*1024))
				_ = subResp.Body.Close()
				if subResp.StatusCode >= 200 && subResp.StatusCode < 300 {
					var subMap map[string]any
					if json.Unmarshal(subBody, &subMap) == nil && subMap != nil {
						if p := firstStringFromMap(subMap, "plan_type"); p != "" {
							resolvedPlan = p
						}
						if until := firstEpochFromMap(subMap, "active_until"); until != nil && *until > 0 {
							t := time.Unix(*until, 0).UTC()
							subExpiresAt = &t
						}
					}
				}
			}
		}
	}
	if subExpiresAt == nil {
		jwtSubExp := claims.SubscriptionExpiresAt
		if jwtSubExp <= 0 {
			jwtSubExp = idClaims.SubscriptionExpiresAt
		}
		if jwtSubExp > 0 {
			t := time.Unix(jwtSubExp, 0).UTC()
			subExpiresAt = &t
		}
	}

	s.persistCodexUsageSnapshot(ctx, accountID, p5, r5, p7, r7, resolvedPlan, balPtr, unlim, subExpiresAt)

	nowStr := now.Format(time.RFC3339)
	win := &sub2AccountUsageWindow{
		FiveHourUsedPercent: p5,
		SevenDayUsedPercent: p7,
		UpdatedAt:           &nowStr,
	}
	if r5 != nil {
		s5 := r5.Format(time.RFC3339)
		win.FiveHourResetAt = &s5
	}
	if r7 != nil {
		s7 := r7.Format(time.RFC3339)
		win.SevenDayResetAt = &s7
	}
	if balPtr != nil {
		win.CreditsBalance = *balPtr
	}
	if unlim != nil {
		win.CreditsUnlimited = *unlim
	}
	if subExpiresAt != nil {
		sExp := subExpiresAt.Format(time.RFC3339)
		uExp := subExpiresAt.Unix()
		win.SubscriptionExpiresAt = &sExp
		win.SubscriptionExpiresAtUnix = &uExp
	}
	return win, nil
}

// POST /admin/api/v1/accounts/{id}/usage/refresh
func (s *Server) handleRefreshSub2AccountUsage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()

	win, err := s.refreshCodexAccountUsage(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 502, "upstream_error", "usage_refresh_failed", err.Error())
		return
	}
	items, _, loadErr := s.loadSub2Accounts(r.Context(), "WHERE a.id = $1", []any{id}, "a.id DESC", 1, 0)
	if loadErr == nil && len(items) > 0 {
		writeJSON(w, 200, map[string]any{"account": items[0], "usage_window": win})
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "usage_window": win})
}

// runSub2AccountConnectionTest executes a real connectivity check for an account (using its proxy if set).
func (s *Server) runSub2AccountConnectionTest(ctx context.Context, accountID int64, modelID string) (bool, int64, string) {
	started := time.Now()
	provider, _, cred, proxyID, err := s.resolveValidAccountCredential(ctx, accountID)
	if err != nil {
		return false, time.Since(started).Milliseconds(), "读取账号凭据失败：" + err.Error()
	}

	if provider == codexProtocol {
		if strings.TrimSpace(modelID) == "" {
			modelID = "gpt-5.4"
		}
		client, cleanup, err := s.httpClientForAccountProxy(ctx, proxyID, 15*time.Second)
		if err != nil {
			return false, time.Since(started).Milliseconds(), "代理客户端初始化失败：" + err.Error()
		}
		defer cleanup()
		payload, _ := json.Marshal(map[string]any{
			"model":        modelID,
			"store":        false,
			"stream":       true,
			"instructions": "Reply with OK.",
			"input": []map[string]any{
				{"type": "message", "role": "user", "content": []map[string]string{{"type": "input_text", "text": "ping"}}},
			},
		})
		targetURL, headers := cred.apply(codexProtocol, http.Header{})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
		if err != nil {
			return false, time.Since(started).Milliseconds(), err.Error()
		}
		req.Header = headers
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		elapsed := time.Since(started).Milliseconds()
		if err != nil {
			return false, elapsed, "上游连接失败：" + err.Error()
		}
		defer resp.Body.Close()
		s.captureCodexRateLimitHeaders(accountID, resp.Header)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return true, elapsed, fmt.Sprintf("Codex 连接成功（模型 %s，HTTP %d，%dms）", modelID, resp.StatusCode, elapsed)
		}
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return false, elapsed, fmt.Sprintf("认证失效（HTTP %d），请刷新令牌或重新授权", resp.StatusCode)
		}
		if resp.StatusCode == 429 {
			return false, elapsed, "当前账号触发上游限流（HTTP 429）"
		}
		return false, elapsed, fmt.Sprintf("上游返回 HTTP %d（模型 %s）", resp.StatusCode, modelID)
	}

	elapsed := time.Since(started).Milliseconds()
	if !cred.valid(provider, time.Now()) {
		return false, elapsed, "WorkBuddy 凭据已过期，请刷新令牌或重新授权"
	}
	return true, elapsed, fmt.Sprintf("WorkBuddy（%s）凭据有效，有效期至 %s", firstNonEmpty(cred.Realm, "cn"), time.Unix(cred.ExpiresAt, 0).Format("2006-01-02 15:04"))
}

// ── Cron Matcher (standard 5-field: minute hour dom month dow) ──

func validateCronExpr(expr string) error {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return errors.New("Cron 表达式必须包含 5 段（分 时 日 月 周），例如 */30 * * * *")
	}
	ranges := [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, f := range fields {
		if !cronFieldValid(f, ranges[i][0], ranges[i][1]) {
			return fmt.Errorf("Cron 第 %d 段格式无效：%s", i+1, f)
		}
	}
	return nil
}

func cronFieldValid(field string, minVal, maxVal int) bool {
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return false
		}
		base := part
		if idx := strings.IndexByte(part, '/'); idx >= 0 {
			step, err := strconv.Atoi(part[idx+1:])
			if err != nil || step <= 0 {
				return false
			}
			base = part[:idx]
		}
		if base == "*" {
			continue
		}
		if idx := strings.IndexByte(base, '-'); idx >= 0 {
			a, errA := strconv.Atoi(base[:idx])
			b, errB := strconv.Atoi(base[idx+1:])
			if errA != nil || errB != nil || a < minVal || b > maxVal || a > b {
				return false
			}
			continue
		}
		v, err := strconv.Atoi(base)
		if err != nil || v < minVal || v > maxVal {
			return false
		}
	}
	return true
}

func cronFieldMatches(field string, val, minVal, maxVal int) bool {
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		step := 1
		base := part
		if idx := strings.IndexByte(part, '/'); idx >= 0 {
			s, err := strconv.Atoi(part[idx+1:])
			if err != nil || s <= 0 {
				continue
			}
			step = s
			base = part[:idx]
		}
		start, end := minVal, maxVal
		if base != "*" {
			if idx := strings.IndexByte(base, '-'); idx >= 0 {
				a, errA := strconv.Atoi(base[:idx])
				b, errB := strconv.Atoi(base[idx+1:])
				if errA != nil || errB != nil {
					continue
				}
				start, end = a, b
			} else {
				v, err := strconv.Atoi(base)
				if err != nil {
					continue
				}
				start, end = v, v
				if strings.Contains(part, "/") {
					end = maxVal
				}
			}
		}
		if val >= start && val <= end && (val-start)%step == 0 {
			return true
		}
	}
	return false
}

func cronMatchesTime(expr string, t time.Time) bool {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return false
	}
	dow := int(t.Weekday())
	dowMatch := cronFieldMatches(fields[4], dow, 0, 7) || (dow == 0 && cronFieldMatches(fields[4], 7, 0, 7))
	return cronFieldMatches(fields[0], t.Minute(), 0, 59) &&
		cronFieldMatches(fields[1], t.Hour(), 0, 23) &&
		cronFieldMatches(fields[2], t.Day(), 1, 31) &&
		cronFieldMatches(fields[3], int(t.Month()), 1, 12) &&
		dowMatch
}

func (s *Server) executeScheduledTestPlan(ctx context.Context, planID int64) (*sub2ScheduledTestResult, error) {
	var accountID int64
	var modelID string
	var maxResults int
	var autoRecover bool
	err := s.store.pool.QueryRow(ctx, `
SELECT account_id, model_id, max_results, auto_recover
FROM account_scheduled_tests
WHERE id=$1`, planID).Scan(&accountID, &modelID, &maxResults, &autoRecover)
	if err != nil {
		return nil, err
	}
	if maxResults <= 0 {
		maxResults = 50
	}

	startedAt := time.Now().UTC()
	testCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ok, latencyMs, msg := s.runSub2AccountConnectionTest(testCtx, accountID, modelID)
	finishedAt := time.Now().UTC()
	status := "failed"
	if ok {
		status = "passed"
	}

	recovered := false
	if ok && autoRecover {
		tag, rErr := s.store.pool.Exec(ctx, `
UPDATE subscription_accounts
SET enabled = TRUE, schedulable = TRUE, last_error = '', cooldown_until = NULL, updated_at = now()
WHERE id = $1 AND (last_error <> '' OR cooldown_until > now() OR NOT schedulable)`, accountID)
		if rErr == nil && tag.RowsAffected() > 0 {
			recovered = true
			_, _ = s.store.pool.Exec(ctx, `DELETE FROM subscription_model_cooldowns WHERE account_id=$1`, accountID)
		}
	}

	var resID int64
	if err := s.store.pool.QueryRow(ctx, `
INSERT INTO account_scheduled_test_results(plan_id, account_id, model_id, status, latency_ms, message, recovered, started_at, finished_at)
VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING id`, planID, accountID, modelID, status, latencyMs, msg, recovered, startedAt, finishedAt).Scan(&resID); err != nil {
		return nil, err
	}

	_, _ = s.store.pool.Exec(ctx, `
UPDATE account_scheduled_tests
SET last_run_at = $2, last_status = $3, last_latency_ms = $4, last_message = $5, updated_at = now()
WHERE id = $1`, planID, finishedAt, status, latencyMs, msg)

	// Prune old records beyond max_results
	_, _ = s.store.pool.Exec(ctx, `
DELETE FROM account_scheduled_test_results
WHERE plan_id = $1 AND id NOT IN (
  SELECT id FROM account_scheduled_test_results WHERE plan_id = $1 ORDER BY id DESC LIMIT $2
)`, planID, maxResults)

	return &sub2ScheduledTestResult{
		ID:         resID,
		PlanID:     planID,
		AccountID:  accountID,
		ModelID:    modelID,
		Status:     status,
		LatencyMs:  latencyMs,
		Message:    msg,
		Recovered:  recovered,
		StartedAt:  startedAt.Format(time.RFC3339),
		FinishedAt: finishedAt.Format(time.RFC3339),
	}, nil
}

func (s *Server) startScheduledTestsLoop() {
	if s == nil || s.store == nil || s.store.pool == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			now := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			rows, err := s.store.pool.Query(ctx, `
SELECT id, cron_expression, last_run_at
FROM account_scheduled_tests
WHERE enabled = TRUE`)
			if err != nil {
				cancel()
				continue
			}
			var due []int64
			for rows.Next() {
				var id int64
				var expr string
				var lastRun *time.Time
				if err := rows.Scan(&id, &expr, &lastRun); err != nil {
					continue
				}
				if !cronMatchesTime(expr, now) {
					continue
				}
				if lastRun != nil && now.Sub(*lastRun) < 55*time.Second {
					continue
				}
				due = append(due, id)
			}
			rows.Close()
			cancel()

			for _, planID := range due {
				pid := planID
				go func() {
					runCtx, runCancel := context.WithTimeout(context.Background(), 25*time.Second)
					defer runCancel()
					_, _ = s.executeScheduledTestPlan(runCtx, pid)
				}()
			}
		}
	}()
}

// GET /admin/api/v1/accounts/{id}/scheduled-tests
func (s *Server) handleListAccountScheduledTests(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	accountID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || accountID <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	rows, err := s.store.pool.Query(r.Context(), `
SELECT id, account_id, model_id, cron_expression, enabled, max_results, auto_recover,
       last_run_at, last_status, last_latency_ms, last_message, created_at, updated_at
FROM account_scheduled_tests
WHERE account_id = $1
ORDER BY id DESC`, accountID)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取定时巡检计划失败")
		return
	}
	defer rows.Close()
	plans := make([]sub2ScheduledTestPlan, 0)
	for rows.Next() {
		var p sub2ScheduledTestPlan
		var lastRun *time.Time
		var createdAt, updatedAt time.Time
		if err := rows.Scan(
			&p.ID, &p.AccountID, &p.ModelID, &p.CronExpression, &p.Enabled, &p.MaxResults, &p.AutoRecover,
			&lastRun, &p.LastStatus, &p.LastLatencyMs, &p.LastMessage, &createdAt, &updatedAt,
		); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "解析定时巡检计划失败")
			return
		}
		if lastRun != nil {
			sVal := lastRun.UTC().Format(time.RFC3339)
			p.LastRunAt = &sVal
		}
		p.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		p.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
		plans = append(plans, p)
	}
	writeJSON(w, 200, map[string]any{"items": plans})
}

// POST /admin/api/v1/accounts/{id}/scheduled-tests
func (s *Server) handleCreateAccountScheduledTest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	accountID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || accountID <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	var req struct {
		ModelID        string `json:"model_id"`
		CronExpression string `json:"cron_expression"`
		Enabled        *bool  `json:"enabled"`
		MaxResults     int    `json:"max_results"`
		AutoRecover    bool   `json:"auto_recover"`
	}
	if decodeJSON(r, 8192, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数无效")
		return
	}
	modelID := strings.TrimSpace(req.ModelID)
	if modelID == "" {
		modelID = "gpt-5.4"
	}
	cronExpr := strings.TrimSpace(req.CronExpression)
	if cronExpr == "" {
		cronExpr = "*/30 * * * *"
	}
	if err := validateCronExpr(cronExpr); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	maxRes := req.MaxResults
	if maxRes <= 0 {
		maxRes = 50
	}
	if maxRes > 500 {
		maxRes = 500
	}

	var p sub2ScheduledTestPlan
	var createdAt, updatedAt time.Time
	err = s.store.pool.QueryRow(r.Context(), `
INSERT INTO account_scheduled_tests(account_id, model_id, cron_expression, enabled, max_results, auto_recover)
VALUES($1, $2, $3, $4, $5, $6)
RETURNING id, account_id, model_id, cron_expression, enabled, max_results, auto_recover, last_status, last_latency_ms, last_message, created_at, updated_at`,
		accountID, modelID, cronExpr, enabled, maxRes, req.AutoRecover).Scan(
		&p.ID, &p.AccountID, &p.ModelID, &p.CronExpression, &p.Enabled, &p.MaxResults, &p.AutoRecover,
		&p.LastStatus, &p.LastLatencyMs, &p.LastMessage, &createdAt, &updatedAt)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "创建定时巡检计划失败")
		return
	}
	p.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	p.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
	writeJSON(w, 201, p)
}

// PUT /admin/api/v1/scheduled-tests/{planId}
func (s *Server) handleUpdateAccountScheduledTest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	planID, err := strconv.ParseInt(r.PathValue("planId"), 10, 64)
	if err != nil || planID <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的计划 ID")
		return
	}
	var req struct {
		ModelID        *string `json:"model_id"`
		CronExpression *string `json:"cron_expression"`
		Enabled        *bool   `json:"enabled"`
		MaxResults     *int    `json:"max_results"`
		AutoRecover    *bool   `json:"auto_recover"`
	}
	if decodeJSON(r, 8192, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数无效")
		return
	}
	sets := []string{"updated_at = now()"}
	args := []any{planID}
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if req.ModelID != nil && strings.TrimSpace(*req.ModelID) != "" {
		sets = append(sets, "model_id = "+addArg(strings.TrimSpace(*req.ModelID)))
	}
	if req.CronExpression != nil {
		expr := strings.TrimSpace(*req.CronExpression)
		if err := validateCronExpr(expr); err != nil {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
			return
		}
		sets = append(sets, "cron_expression = "+addArg(expr))
	}
	if req.Enabled != nil {
		sets = append(sets, "enabled = "+addArg(*req.Enabled))
	}
	if req.MaxResults != nil {
		mr := *req.MaxResults
		if mr < 1 {
			mr = 1
		}
		if mr > 500 {
			mr = 500
		}
		sets = append(sets, "max_results = "+addArg(mr))
	}
	if req.AutoRecover != nil {
		sets = append(sets, "auto_recover = "+addArg(*req.AutoRecover))
	}

	var p sub2ScheduledTestPlan
	var lastRun *time.Time
	var createdAt, updatedAt time.Time
	err = s.store.pool.QueryRow(r.Context(), `
UPDATE account_scheduled_tests
SET `+strings.Join(sets, ", ")+`
WHERE id = $1
RETURNING id, account_id, model_id, cron_expression, enabled, max_results, auto_recover,
          last_run_at, last_status, last_latency_ms, last_message, created_at, updated_at`, args...).Scan(
		&p.ID, &p.AccountID, &p.ModelID, &p.CronExpression, &p.Enabled, &p.MaxResults, &p.AutoRecover,
		&lastRun, &p.LastStatus, &p.LastLatencyMs, &p.LastMessage, &createdAt, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "巡检计划不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "更新巡检计划失败")
		return
	}
	if lastRun != nil {
		sVal := lastRun.UTC().Format(time.RFC3339)
		p.LastRunAt = &sVal
	}
	p.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	p.UpdatedAt = updatedAt.UTC().Format(time.RFC3339)
	writeJSON(w, 200, p)
}

// DELETE /admin/api/v1/scheduled-tests/{planId}
func (s *Server) handleDeleteAccountScheduledTest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	planID, err := strconv.ParseInt(r.PathValue("planId"), 10, 64)
	if err != nil || planID <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的计划 ID")
		return
	}
	tag, err := s.store.pool.Exec(r.Context(), `DELETE FROM account_scheduled_tests WHERE id=$1`, planID)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "删除巡检计划失败")
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "巡检计划不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": planID})
}

// POST /admin/api/v1/scheduled-tests/{planId}/run
func (s *Server) handleRunAccountScheduledTest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	planID, err := strconv.ParseInt(r.PathValue("planId"), 10, 64)
	if err != nil || planID <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的计划 ID")
		return
	}
	res, err := s.executeScheduledTestPlan(r.Context(), planID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "巡检计划不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "执行巡检失败："+err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// GET /admin/api/v1/scheduled-tests/{planId}/results
func (s *Server) handleListAccountScheduledTestResults(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	planID, err := strconv.ParseInt(r.PathValue("planId"), 10, 64)
	if err != nil || planID <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的计划 ID")
		return
	}
	limit := parsePositiveInt(r.URL.Query().Get("limit"), 30, 1, 200)
	rows, err := s.store.pool.Query(r.Context(), `
SELECT id, plan_id, account_id, model_id, status, latency_ms, message, recovered, started_at, finished_at
FROM account_scheduled_test_results
WHERE plan_id = $1
ORDER BY id DESC
LIMIT $2`, planID, limit)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取巡检历史失败")
		return
	}
	defer rows.Close()
	items := make([]sub2ScheduledTestResult, 0)
	for rows.Next() {
		var item sub2ScheduledTestResult
		var startedAt, finishedAt time.Time
		if err := rows.Scan(
			&item.ID, &item.PlanID, &item.AccountID, &item.ModelID, &item.Status,
			&item.LatencyMs, &item.Message, &item.Recovered, &startedAt, &finishedAt,
		); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "解析巡检历史失败")
			return
		}
		item.StartedAt = startedAt.UTC().Format(time.RFC3339)
		item.FinishedAt = finishedAt.UTC().Format(time.RFC3339)
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}
