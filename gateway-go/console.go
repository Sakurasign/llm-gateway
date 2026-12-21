package main

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

type userCredentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

var consoleUsername = regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,64}$`)

func validateUserCredentials(username, password string) string {
	if !consoleUsername.MatchString(username) {
		return "用户名需为 3–64 位字母、数字、点、下划线或连字符"
	}
	if len(password) > 72 || utf8.RuneCountInString(password) < 12 {
		return "密码需至少 12 位且不超过 72 字节"
	}
	return ""
}

func (s *Server) handleImportUsers(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Text string `json:"text"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &input); err != nil || strings.TrimSpace(input.Text) == "" || len(input.Text) > 16384 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"message": "请填写账号和密码，导入文本不能超过 16384 字节"})
		return
	}
	lines := strings.Split(strings.ReplaceAll(input.Text, "\r\n", "\n"), "\n")
	count := 0
	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	if count > 100 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"message": "每次最多导入 100 个账号"})
		return
	}
	type issue struct {
		Line    int    `json:"line"`
		Message string `json:"message"`
	}
	issues := make([]issue, 0)
	imported := 0
	for index, line := range lines {
		line = strings.TrimLeft(line, " \t")
		if line == "" {
			continue
		}
		split := strings.IndexAny(line, " \t")
		message := "需要同时填写账号和密码"
		if split >= 0 {
			username := line[:split]
			password := strings.TrimLeft(line[split:], " \t")
			message = validateUserCredentials(username, password)
			if message == "" {
				_, err := s.store.CreateUser(r.Context(), username, password, "USER")
				if err == nil {
					imported++
					continue
				}
				message = "账号创建失败"
				if errors.Is(err, ErrConflict) {
					message = "用户名已存在"
				}
			}
		}
		issues = append(issues, issue{Line: index + 1, Message: message})
	}
	writeJSON(w, http.StatusOK, map[string]any{"imported": imported, "issues": issues})
}

func (s *Store) ListModels(ctx context.Context, groupID int64) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT c.virtual_model,c.upstream_model,c.protocol FROM channels c WHERE c.enabled AND COALESCE(c.pool_group_id,0)=$1
 AND (c.pool_group_id IS NULL OR (EXISTS(SELECT 1 FROM groups g WHERE g.id=c.pool_group_id AND g.subscription_enabled) AND `+subscriptionRouteHasAccount+`))`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	models := make([]string, 0)
	for rows.Next() {
		var virtual, upstream, protocol string
		if err := rows.Scan(&virtual, &upstream, &protocol); err != nil {
			return nil, err
		}
		if seen[virtual] {
			continue
		}
		if isFreeUnpricedProtocol(protocol) {
			models = append(models, virtual)
			seen[virtual] = true
			continue
		}
		if _, err := s.GetPricingForChannel(protocol, upstream); err == nil {
			models = append(models, virtual)
			seen[virtual] = true
		}
	}
	sort.Strings(models)
	return models, rows.Err()
}

func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	_, _, groupID, err := s.store.LookupAPIKey(r.Context(), extractProxyKey(r))
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "authentication_error", "invalid_api_key", "Invalid API key")
		return
	}
	models, err := s.store.ListModels(r.Context(), groupID)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Failed to list models")
		return
	}
	data := make([]map[string]string, 0, len(models))
	for _, model := range models {
		data = append(data, map[string]string{"id": model, "object": "model", "owned_by": "sakura"})
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
}
