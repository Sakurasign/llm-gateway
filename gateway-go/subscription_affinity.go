package main

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const affinityTTL = 20 * time.Minute

type workSessionAffinity struct {
	mu       sync.Mutex
	accounts map[[32]byte]affinityAccount
}

type affinityAccount struct {
	id      int64
	expires time.Time
}

func workSessionKey(keyID, channelID int64, header http.Header, payload map[string]json.RawMessage) [32]byte {
	session := strings.TrimSpace(header.Get("X-Session-Id"))
	if session == "" {
		session = strings.TrimSpace(header.Get("Session-Id"))
	}
	if session == "" {
		_ = json.Unmarshal(payload["prompt_cache_key"], &session)
		session = strings.TrimSpace(session)
	}
	if session == "" || len(session) > 128 {
		return [32]byte{}
	}
	return sha256.Sum256([]byte(strconv.FormatInt(keyID, 10) + ":" + strconv.FormatInt(channelID, 10) + ":" + session))
}

func (s *workSessionAffinity) preferred(key [32]byte, now time.Time) int64 {
	if key == [32]byte{} {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.accounts[key]
	if !ok {
		return 0
	}
	if !now.Before(entry.expires) {
		delete(s.accounts, key)
		return 0
	}
	return entry.id
}

func (s *workSessionAffinity) remember(key [32]byte, id int64, now time.Time) {
	if key == [32]byte{} || id == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accounts == nil {
		s.accounts = make(map[[32]byte]affinityAccount)
	}
	if len(s.accounts) >= 4096 {
		for key, entry := range s.accounts {
			if !now.Before(entry.expires) {
				delete(s.accounts, key)
			}
		}
		if _, exists := s.accounts[key]; !exists && len(s.accounts) >= 4096 {
			return
		}
	}
	s.accounts[key] = affinityAccount{id: id, expires: now.Add(affinityTTL)}
}
