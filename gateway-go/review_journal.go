package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Only accounting metadata is written. The directory belongs to one database/schema.
type reviewJournal string

type reviewEntry struct {
	Observation  reviewObservation `json:"observation"`
	UnsentUserID int64             `json:"unsent_user_id,omitempty"`
}

func (j reviewJournal) save(id string, entry reviewEntry) error {
	file, err := os.CreateTemp(string(j), ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(entry)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(file.Name(), filepath.Join(string(j), id+".json"))
}

func (s *Server) stageReview(id string, entry reviewEntry) bool {
	if s.reviewJournal == "" {
		return false
	}
	if err := s.reviewJournal.save(id, entry); err != nil {
		log.Printf("could not save billing recovery for %s (%T)", id, err)
		return false
	}
	return true
}

func (s *Server) clearReview(id string) {
	if err := os.Remove(filepath.Join(string(s.reviewJournal), id+".json")); err != nil && !os.IsNotExist(err) {
		log.Printf("could not clear billing recovery for %s (%T)", id, err)
	}
}

func (s *Server) persistReview(id string, entry reviewEntry, staged bool) {
	if !staged {
		staged = s.stageReview(id, entry)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.applyReviewEntry(ctx, id, entry); err == nil {
		if staged {
			s.clearReview(id)
		}
	} else if staged {
		log.Printf("recorded pending billing recovery for %s", id)
	} else {
		log.Printf("could not persist pending billing recovery for %s (%T)", id, err)
	}
}

func (s *Server) applyReviewEntry(ctx context.Context, id string, entry reviewEntry) error {
	if entry.UnsentUserID != 0 {
		_, _, err := s.store.Settle(ctx, SettleParams{RequestID: id, UserID: entry.UnsentUserID,
			RefundOnly: true, HTTPStatus: entry.Observation.Status})
		if errors.Is(err, ErrNotFound) {
			return nil // PostgreSQL confirmed that the preauthorization never committed.
		}
		return err
	}
	return s.store.flagReview(ctx, id, entry.Observation)
}

func (s *Server) replayReviewJournal(ctx context.Context, minAge time.Duration) error {
	entries, err := os.ReadDir(string(s.reviewJournal))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !entry.Type().IsRegular() || !strings.HasPrefix(id, "req_") || len(id) != 36 {
			continue
		}
		if _, err := hex.DecodeString(id[4:]); err != nil {
			continue
		}
		if minAge > 0 {
			info, err := entry.Info()
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			if time.Since(info.ModTime()) < minAge {
				continue
			}
		}
		path := filepath.Join(string(s.reviewJournal), name)
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		var recovery reviewEntry
		if err := json.Unmarshal(data, &recovery); err != nil || recovery.Observation.Reason == "" {
			log.Printf("invalid billing recovery entry for %s", id)
			continue
		}
		if err := s.applyReviewEntry(ctx, id, recovery); errors.Is(err, ErrConflict) {
			log.Printf("conflicting billing recovery outcome for %s", id)
			continue
		} else if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) recoverPendingBilling(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		run, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := s.replayReviewJournal(run, 20*time.Second)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Printf("could not replay billing recovery (%T)", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func makeReviewJournal(store *Store) (reviewJournal, error) {
	base := strings.TrimSpace(os.Getenv("SAKURA_BILLING_JOURNAL_DIR"))
	if base == "" {
		var err error
		base, err = os.UserConfigDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(base, "Sakura", "billing-recovery")
	}
	cfg := store.pool.Config().ConnConfig
	var schema string
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		return "", err
	}
	scope := fmt.Sprintf("%s:%d/%s/%s", cfg.Host, cfg.Port, cfg.Database, schema)
	dir := filepath.Join(base, hex.EncodeToString(sha256Bytes(scope)[:12]))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return reviewJournal(dir), nil
}
