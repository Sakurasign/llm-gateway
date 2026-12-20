package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"image/png"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

const mfaSchema = `
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS recovery_until TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS portal_mfa (
 user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 secret BYTEA, last_step BIGINT NOT NULL DEFAULT -1,
 recovery BYTEA[] NOT NULL DEFAULT '{}', failures INT NOT NULL DEFAULT 0,
 blocked_until TIMESTAMPTZ, pending BYTEA, pending_session BYTEA, pending_until TIMESTAMPTZ
);`

// The sealed value is specific to this local user and cannot be used as a channel credential.
func (s *Store) sealFactor(id int64, secret string) ([]byte, error) {
	n := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return s.aead.Seal(n, n, []byte(secret), []byte(fmt.Sprintf("portal-mfa:%d", id))), nil
}

func (s *Store) factorStep(id int64, sealed []byte, code string, last int64) (int64, error) {
	n := s.aead.NonceSize()
	if len(sealed) <= n {
		return 0, errors.New("invalid local factor")
	}
	secret, err := s.aead.Open(nil, sealed[:n], sealed[n:], []byte(fmt.Sprintf("portal-mfa:%d", id)))
	if err != nil {
		return 0, err
	}
	step := time.Now().Unix() / 30
	for _, v := range []int64{step, step - 1, step + 1} {
		if v > last && len(code) == 6 && hotp.Validate(code, uint64(v), string(secret)) {
			return v, nil
		}
	}
	return 0, ErrUnauthorized
}

// Login and enrollment lock the same user before checking MFA or issuing a session.
func (s *Store) verifyFactor(ctx context.Context, tx pgx.Tx, id int64, code string) error {
	var secret []byte
	var last int64
	var recovery [][]byte
	var blocked bool
	err := tx.QueryRow(ctx, `SELECT secret,last_step,recovery,COALESCE(blocked_until>now(),false) FROM portal_mfa WHERE user_id=$1 AND secret IS NOT NULL`, id).Scan(&secret, &last, &recovery, &blocked)
	if errors.Is(err, pgx.ErrNoRows) {
		if code != "" {
			return ErrUnauthorized
		}
		return nil
	}
	if err != nil {
		return err
	}
	if blocked || code == "" {
		return ErrUnauthorized
	}
	step, err := s.factorStep(id, secret, code, last)
	if errors.Is(err, ErrUnauthorized) && len(code) == 32 {
		for i, h := range recovery {
			if subtle.ConstantTimeCompare(h, sha256Bytes(code)) == 1 {
				recovery = append(recovery[:i], recovery[i+1:]...)
				step = last
				if _, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id); err != nil {
					return err
				}
				if _, err = tx.Exec(ctx, `UPDATE portal_mfa SET pending=NULL,pending_until=NULL,pending_session=NULL WHERE user_id=$1`, id); err != nil {
					return err
				}
				break
			}
		}
	}
	if errors.Is(err, ErrUnauthorized) {
		_, err = tx.Exec(ctx, `UPDATE portal_mfa SET failures=(failures+1)%5,blocked_until=CASE WHEN failures>=4 THEN now()+interval '5 minutes' END WHERE user_id=$1`, id)
		if err != nil {
			return err
		}
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE portal_mfa SET failures=0,blocked_until=NULL,last_step=$2,recovery=$3 WHERE user_id=$1`, id, step, recovery)
	return err
}

func (s *Server) handleMFA(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	u := currentUser(r)
	session := sha256Bytes(extractBearer(r))
	fail := func() { writeJSON(w, 500, map[string]string{"message": "无法更新验证器，请重试"}) }
	if r.Method == http.MethodGet {
		var enabled bool
		var remaining int
		err := s.store.pool.QueryRow(ctx, `SELECT secret IS NOT NULL,cardinality(recovery) FROM portal_mfa WHERE user_id=$1`, u.ID).Scan(&enabled, &remaining)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			fail()
			return
		}
		writeJSON(w, 200, map[string]any{"enabled": enabled, "remaining": remaining})
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if decodeJSON(r, 4096, &req) != nil {
		writeJSON(w, 400, map[string]string{"message": "请检查输入"})
		return
	}
	tx, err := s.store.pool.Begin(ctx)
	if err != nil {
		fail()
		return
	}
	defer tx.Rollback(ctx)
	var hash string
	if err = tx.QueryRow(ctx, `SELECT password_hash FROM users WHERE id=$1 FOR UPDATE`, u.ID).Scan(&hash); err != nil {
		fail()
		return
	}
	var valid bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sessions WHERE user_id=$1 AND token_hash=$2 AND expires_at>now())`, u.ID, session).Scan(&valid); err != nil {
		fail()
		return
	}
	if !valid {
		writeJSON(w, 401, nil)
		return
	}
	code := strings.TrimSpace(req.Code)
	if r.PathValue("action") == "start" {
		denied := func() {
			writeJSON(w, 403, map[string]string{"message": "密码或当前验证码不正确、已使用或暂被锁定"})
		}
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
			denied()
			return
		}
		// Use a recovery login for replacement when the old authenticator is unavailable.
		if len(code) == 32 {
			writeJSON(w, 400, map[string]string{"message": "请先使用恢复码登录，再通过恢复会话换绑"})
			return
		}
		var recovered bool
		if err = tx.QueryRow(ctx, `SELECT COALESCE(recovery_until>now(),false) FROM sessions WHERE token_hash=$1`, session).Scan(&recovered); err != nil {
			fail()
			return
		}
		if !recovered {
			err = s.store.verifyFactor(ctx, tx, u.ID, code)
			if errors.Is(err, ErrUnauthorized) {
				if tx.Commit(ctx) != nil {
					fail()
					return
				}
				denied()
				return
			}
			if err != nil {
				fail()
				return
			}
		}
		key, err := totp.Generate(totp.GenerateOpts{Issuer: "Sakura Gateway", AccountName: u.Username})
		if err != nil {
			fail()
			return
		}
		sealed, err := s.store.sealFactor(u.ID, key.Secret())
		if err != nil {
			fail()
			return
		}
		image, err := key.Image(256, 256)
		var buf bytes.Buffer
		if err != nil || png.Encode(&buf, image) != nil {
			fail()
			return
		}
		_, err = tx.Exec(ctx, `INSERT INTO portal_mfa(user_id,pending,pending_session,pending_until) VALUES($1,$2,$3,now()+interval '5 minutes') ON CONFLICT(user_id) DO UPDATE SET pending=excluded.pending,pending_session=excluded.pending_session,pending_until=excluded.pending_until`, u.ID, sealed, session)
		if err != nil || tx.Commit(ctx) != nil {
			fail()
			return
		}
		writeJSON(w, 200, map[string]string{"secret": key.Secret(), "qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())})
		return
	}
	if r.PathValue("action") != "confirm" {
		writeJSON(w, 404, nil)
		return
	}
	var pending []byte
	err = tx.QueryRow(ctx, `SELECT pending FROM portal_mfa WHERE user_id=$1 AND pending_session=$2 AND pending_until>now()`, u.ID, session).Scan(&pending)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, 409, map[string]string{"message": "绑定已过期，请重新开始"})
		return
	}
	if err != nil {
		fail()
		return
	}
	step, err := s.store.factorStep(u.ID, pending, code, -1)
	if errors.Is(err, ErrUnauthorized) {
		writeJSON(w, 400, map[string]string{"message": "新验证器的验证码不正确"})
		return
	}
	if err != nil {
		fail()
		return
	}
	codes := make([]string, 8)
	hashes := make([][]byte, len(codes))
	for i := range codes {
		codes[i], err = randomHex(16)
		if err != nil {
			fail()
			return
		}
		hashes[i] = sha256Bytes(codes[i])
	}
	_, err = tx.Exec(ctx, `UPDATE portal_mfa SET secret=pending,last_step=$2,recovery=$3,failures=0,blocked_until=NULL,pending=NULL,pending_session=NULL,pending_until=NULL WHERE user_id=$1`, u.ID, step, hashes)
	if err != nil {
		fail()
		return
	}
	if _, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, u.ID); err != nil || tx.Commit(ctx) != nil {
		fail()
		return
	}
	writeJSON(w, 200, map[string]any{"codes": codes})
}
