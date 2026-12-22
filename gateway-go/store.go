package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrNotFound            = errors.New("not found")
	ErrConflict            = errors.New("conflict")
	ErrInsufficientBalance = errors.New("insufficient balance")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrNotPriced           = errors.New("no priced route")
	ErrKeyIssuanceDisabled = errors.New("self-service key issuance disabled")
	ErrFreeRequestCost     = errors.New("free request cannot have non-zero cost")
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS users (
	id BIGSERIAL PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'USER' CHECK (role IN ('USER', 'ADMIN', 'SUPER_ADMIN')),
	balance_micro BIGINT NOT NULL DEFAULT 0,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS can_self_issue_keys BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS legacy_key_group_ids BIGINT[] NOT NULL DEFAULT '{}';
CREATE UNIQUE INDEX IF NOT EXISTS users_username_casefold ON users(lower(username));
CREATE UNIQUE INDEX IF NOT EXISTS users_single_super_admin ON users(role) WHERE role = 'SUPER_ADMIN';

CREATE TABLE IF NOT EXISTS sessions (
	token_hash BYTEA PRIMARY KEY,
	user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	expires_at TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

CREATE TABLE IF NOT EXISTS groups (
	id BIGSERIAL PRIMARY KEY,
	user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_groups_user_id ON groups(user_id);

CREATE TABLE IF NOT EXISTS api_keys (
	id BIGSERIAL PRIMARY KEY,
	user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	group_id BIGINT NOT NULL DEFAULT 0,
	name TEXT NOT NULL,
	key_prefix TEXT NOT NULL,
	key_hash BYTEA NOT NULL UNIQUE,
	revoked BOOLEAN NOT NULL DEFAULT FALSE,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE api_keys ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS legacy_key_options JSONB;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS nonce BYTEA;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS ciphertext BYTEA;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS revoked_by BIGINT REFERENCES users(id);
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_api_keys_user_id ON api_keys(user_id);

CREATE TABLE IF NOT EXISTS channels (
	id BIGSERIAL PRIMARY KEY,
	name TEXT NOT NULL,
	protocol TEXT NOT NULL,
	base_url TEXT NOT NULL,
	api_key_nonce BYTEA NOT NULL,
	api_key_ciphertext BYTEA NOT NULL,
	virtual_model TEXT NOT NULL,
	upstream_model TEXT NOT NULL,
	enabled BOOLEAN NOT NULL DEFAULT TRUE,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE channels ADD COLUMN IF NOT EXISTS legacy_channel_id BIGINT;
ALTER TABLE channels ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_channels_virtual_model ON channels(virtual_model, enabled);
CREATE TABLE IF NOT EXISTS config_revision (
 singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK(singleton),
 version BIGINT NOT NULL DEFAULT 0
);
INSERT INTO config_revision DEFAULT VALUES ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS request_logs (
	request_id TEXT PRIMARY KEY,
	user_id BIGINT NOT NULL REFERENCES users(id),
	api_key_id BIGINT REFERENCES api_keys(id),
	channel_id BIGINT REFERENCES channels(id),
	endpoint TEXT NOT NULL,
	virtual_model TEXT NOT NULL,
	upstream_model TEXT NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('RESERVED', 'SETTLED', 'REFUNDED', 'REVIEW_REQUIRED')),
	http_status INT NOT NULL DEFAULT 0,
	reserved_micro BIGINT NOT NULL DEFAULT 0,
	cost_micro BIGINT NOT NULL DEFAULT 0,
	input_tokens BIGINT NOT NULL DEFAULT 0,
	output_tokens BIGINT NOT NULL DEFAULT 0,
	cache_read_tokens BIGINT NOT NULL DEFAULT 0,
	cache_write_tokens BIGINT NOT NULL DEFAULT 0,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	settled_at TIMESTAMPTZ
);
ALTER TABLE request_logs ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE request_logs DROP CONSTRAINT IF EXISTS request_logs_status_check;
ALTER TABLE request_logs ADD CONSTRAINT request_logs_status_check CHECK (status IN ('RESERVED','SETTLED','REFUNDED','REVIEW_REQUIRED'));
ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS review_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS legacy_reservation BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE request_logs SET legacy_reservation=TRUE WHERE NOT legacy_reservation AND left(review_reason,19)='legacy_reservation_';
ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS upstream_request_id TEXT NOT NULL DEFAULT '';
ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS observed_cost_micro BIGINT;
ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS late_review_evidence JSONB;
ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS elapsed_ms BIGINT;
ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS gateway_stream BOOLEAN;
ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS free_protocol BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE request_logs l SET free_protocol=TRUE FROM channels c WHERE l.channel_id=c.id AND c.protocol='workbuddy' AND NOT l.free_protocol;
CREATE INDEX IF NOT EXISTS idx_request_logs_created_at ON request_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_requests_for_review ON request_logs(created_at, request_id) WHERE status = 'REVIEW_REQUIRED';
CREATE INDEX IF NOT EXISTS idx_request_logs_user_id ON request_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_unfinished_requests ON request_logs(created_at) WHERE status = 'RESERVED';

CREATE TABLE IF NOT EXISTS balance_ledger (
	id BIGSERIAL PRIMARY KEY,
	user_id BIGINT NOT NULL REFERENCES users(id),
	request_id TEXT,
	kind TEXT NOT NULL CHECK (kind IN ('LEGACY_OPENING', 'ADMIN_CREDIT', 'RESERVE', 'SETTLE_REFUND', 'SETTLE_EXTRA', 'SETTLE_EXACT', 'FULL_REFUND')),
	delta_micro BIGINT NOT NULL,
	balance_after_micro BIGINT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	UNIQUE (request_id, kind)
);
ALTER TABLE balance_ledger DROP CONSTRAINT IF EXISTS balance_ledger_kind_check;
ALTER TABLE balance_ledger ADD CONSTRAINT balance_ledger_kind_check CHECK (kind IN ('LEGACY_OPENING','ADMIN_CREDIT','RESERVE','SETTLE_REFUND','SETTLE_EXTRA','SETTLE_EXACT','FULL_REFUND'));
ALTER TABLE balance_ledger ADD COLUMN IF NOT EXISTS reconciled_by BIGINT REFERENCES users(id);
CREATE INDEX IF NOT EXISTS idx_balance_ledger_user_id ON balance_ledger(user_id);
` + subscriptionSchema + legacyBillsSchema + legacySubscriptionSchema + mfaSchema + gptVaultSchema + proxySchema + codexIntegrationsSchema + sub2ManagementSchema + sub2ScheduledTestsSchema

type User struct {
	ID                int64     `json:"id"`
	Username          string    `json:"username"`
	Role              string    `json:"role"`
	BalanceMicro      int64     `json:"balance_micro"`
	CreatedAt         time.Time `json:"createdAt"`
	LegacyKeyGroupIDs []int64   `json:"legacy_key_group_ids"`
}

type Group struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
}

type APIKeyInfo struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	GroupID   int64     `json:"group_id"`
	KeyPrefix string    `json:"prefix"`
	Status    int       `json:"status"`
	ExpiresAt *int64    `json:"expires_at"`
	Managed   bool      `json:"managed"`
	GroupName string    `json:"group_name"`
	Platform  string    `json:"platform,omitempty"`
	CreatedAt time.Time `json:"-"`
}

type Channel struct {
	ID                   int64     `json:"id"`
	Name                 string    `json:"name"`
	Protocol             string    `json:"protocol"`
	BaseURL              string    `json:"baseUrl"`
	VirtualModel         string    `json:"virtualModel"`
	UpstreamModel        string    `json:"upstreamModel"`
	Enabled              bool      `json:"enabled"`
	CreatedAt            time.Time `json:"createdAt"`
	legacyChannelID      int64
	subscriptionIdentity string
	subscriptionFormat   int
	maxInFlight          int
	priority             int
	lastUsedUnix         int64
	poolGroupID          *int64
	nonce                []byte
	ciphertext           []byte
}

type ReserveParams struct {
	RequestID             string
	UserID                int64
	APIKeyID              int64
	ChannelID             int64
	Endpoint              string
	VirtualModel          string
	UpstreamModel         string
	ReserveMicro          int64
	Stream                *bool
	SubscriptionAccountID *int64
}

type SettleParams struct {
	RequestID        string
	UserID           int64
	RefundOnly       bool
	HTTPStatus       int
	CostMicro        int64
	InputTokens      int64
	OutputTokens     int64
	CacheReadTokens  int64
	CacheWriteTokens int64
	ElapsedMillis    *int64
	review           *reconciliation
}

type reconciliation struct {
	actorID       int64
	evidence      string
	legacyPosting string
}

type Store struct {
	prices map[string]Pricing
	pool   *pgxpool.Pool
	aead   cipher.AEAD
}

func NewStore(pool *pgxpool.Pool, dataKey []byte) (*Store, error) {
	if len(dataKey) != 32 {
		return nil, errors.New("data key must be 32 bytes")
	}
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	prices, err := loadPriceCatalog()
	if err != nil {
		return nil, err
	}
	return &Store{pool: pool, aead: aead, prices: prices}, nil
}

func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *Store) EncryptSecret(plaintext string) (nonce, ciphertext []byte, err error) {
	nonce = make([]byte, s.aead.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = s.aead.Seal(nil, nonce, []byte(plaintext), nil)
	return nonce, ciphertext, nil
}

func (s *Store) DecryptSecret(nonce, ciphertext []byte) (string, error) {
	if len(nonce) != s.aead.NonceSize() {
		return "", errors.New("invalid nonce size")
	}
	plain, err := s.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func sha256Bytes(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func NewRequestID() (string, error) {
	h, err := randomHex(16)
	if err != nil {
		return "", err
	}
	return "req_" + h, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (s *Store) MigrateAndSeed(ctx context.Context, adminUsername, adminPassword string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext(current_schema() || ':sakura-init'))`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, schemaSQL); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	var root string
	err = tx.QueryRow(ctx, `SELECT username FROM users WHERE role='SUPER_ADMIN'`).Scan(&root)
	if err == nil && !strings.EqualFold(root, adminUsername) {
		return errors.New("database already belongs to a different super administrator")
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("check super administrator: %w", err)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		hash, err := bcrypt.GenerateFromPassword([]byte(adminPassword), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("hash admin password: %w", err)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO users(username,password_hash,role) VALUES($1,$2,'SUPER_ADMIN')`, adminUsername, string(hash)); err != nil {
			return fmt.Errorf("seed super administrator: %w", err)
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) AuthenticateUser(ctx context.Context, username, password, code string) (User, string, error) {
	var u User
	var hash string
	err := s.pool.QueryRow(ctx,
		`SELECT id, username, password_hash, role, balance_micro, created_at FROM users WHERE username = $1`,
		username,
	).Scan(&u.ID, &u.Username, &hash, &u.Role, &u.BalanceMicro, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, "", ErrUnauthorized
	}
	if err != nil {
		return User{}, "", err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return User{}, "", ErrUnauthorized
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return User{}, "", err
	}
	defer tx.Rollback(ctx)
	if err = tx.QueryRow(ctx, `SELECT role FROM users WHERE id=$1 AND password_hash=$2 FOR UPDATE`, u.ID, hash).Scan(&u.Role); err != nil {
		return User{}, "", err
	}
	if err = s.verifyFactor(ctx, tx, u.ID, code); err != nil {
		if errors.Is(err, ErrUnauthorized) {
			if commitErr := tx.Commit(ctx); commitErr != nil {
				return User{}, "", commitErr
			}
		}
		return User{}, "", err
	}
	token, err := randomHex(32)
	if err != nil {
		return User{}, "", err
	}
	expiresAt := time.Now().Add(24 * time.Hour)
	_, err = tx.Exec(ctx,
		`INSERT INTO sessions (token_hash, user_id, expires_at,recovery_until) VALUES ($1, $2, $3,CASE WHEN $4 THEN now()+interval '10 minutes' END)`,
		sha256Bytes(token), u.ID, expiresAt, len(code) == 32,
	)
	if err != nil {
		return User{}, "", err
	}
	return u, token, tx.Commit(ctx)
}

func (s *Store) LookupSession(ctx context.Context, token string) (User, error) {
	if token == "" {
		return User{}, ErrUnauthorized
	}
	var u User
	err := s.pool.QueryRow(ctx, `
		SELECT u.id, u.username, u.role, u.balance_micro, u.created_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > NOW()`,
		sha256Bytes(token),
	).Scan(&u.ID, &u.Username, &u.Role, &u.BalanceMicro, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrUnauthorized
	}
	return u, err
}

func (s *Store) CreateUser(ctx context.Context, username, password, role string) (User, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, err
	}
	var u User
	err = s.pool.QueryRow(ctx, `
		INSERT INTO users (username, password_hash, role, balance_micro)
		VALUES ($1, $2, $3, 0)
		RETURNING id, username, role, balance_micro, created_at`,
		username, string(hash), role,
	).Scan(&u.ID, &u.Username, &u.Role, &u.BalanceMicro, &u.CreatedAt)
	if isUniqueViolation(err) {
		return User{}, ErrConflict
	}
	return u, err
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.pool.Query(ctx, `SELECT id,username,role,balance_micro,created_at,CASE WHEN NOT can_self_issue_keys THEN legacy_key_group_ids END FROM users ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]User, 0)
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.BalanceMicro, &u.CreatedAt, &u.LegacyKeyGroupIDs); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUserRole(ctx context.Context, userID int64, role string) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `
		UPDATE users SET role = $1, updated_at = NOW()
		WHERE id = $2 AND role <> 'SUPER_ADMIN'
		RETURNING id, username, role, balance_micro, created_at`,
		role, userID,
	).Scan(&u.ID, &u.Username, &u.Role, &u.BalanceMicro, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

func (s *Store) AddCredit(ctx context.Context, userID, deltaMicro int64, note string) (int64, error) {
	if deltaMicro <= 0 {
		return 0, errors.New("credit must be positive")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	var bal int64
	err = tx.QueryRow(ctx, `SELECT balance_micro FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&bal)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	newBal := bal + deltaMicro
	if newBal < bal {
		return 0, errors.New("balance overflow")
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET balance_micro = $1, updated_at = NOW() WHERE id = $2`, newBal, userID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO balance_ledger (user_id, request_id, kind, delta_micro, balance_after_micro, note) VALUES ($1, NULL, 'ADMIN_CREDIT', $2, $3, $4)`,
		userID, deltaMicro, newBal, note,
	); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return newBal, nil
}

func (s *Store) ListGroups(ctx context.Context, userID int64) ([]Group, error) {
	var unrestricted bool
	var approved []int64
	if err := s.pool.QueryRow(ctx, `SELECT can_self_issue_keys,legacy_key_group_ids FROM users WHERE id=$1`, userID).Scan(&unrestricted, &approved); err != nil {
		return nil, err
	}
	if !unrestricted && len(approved) == 0 {
		return []Group{}, nil
	}
	groups, err := s.availableGroups(ctx)
	if err != nil || unrestricted {
		return groups, err
	}
	return slices.DeleteFunc(groups, func(group Group) bool { return !slices.Contains(approved, group.ID) }), nil
}

func (s *Store) availableGroups(ctx context.Context) ([]Group, error) {
	models, err := s.ListModels(ctx, 0)
	if err != nil {
		return nil, err
	}
	groups, err := s.subscriptionGroups(ctx)
	if err != nil {
		return nil, err
	}
	if len(models) > 0 {
		groups = append([]Group{{ID: 0, Name: "通用渠道"}}, groups...)
	}
	return groups, nil
}

func (s *Store) CreateAPIKey(ctx context.Context, userID, groupID int64, name string) (APIKeyInfo, string, error) {
	groups, err := s.ListGroups(ctx, userID)
	if err != nil {
		return APIKeyInfo{}, "", err
	}
	if !slices.ContainsFunc(groups, func(group Group) bool { return group.ID == groupID }) {
		var allowed bool
		if err := s.pool.QueryRow(ctx, `SELECT can_self_issue_keys OR $2=ANY(legacy_key_group_ids) FROM users WHERE id=$1`, userID, groupID).Scan(&allowed); err != nil {
			return APIKeyInfo{}, "", err
		}
		if !allowed {
			return APIKeyInfo{}, "", ErrKeyIssuanceDisabled
		}
		return APIKeyInfo{}, "", ErrNotFound
	}
	secret, err := randomHex(24)
	if err != nil {
		return APIKeyInfo{}, "", err
	}
	rawKey := "sk-sakura-" + secret
	prefix := rawKey[:14]
	nonce, ciphertext, err := s.sealClientKey(userID, rawKey)
	if err != nil {
		return APIKeyInfo{}, "", err
	}
	var info APIKeyInfo
	err = s.pool.QueryRow(ctx, `
		INSERT INTO api_keys (user_id, group_id, name, key_prefix, key_hash, nonce, ciphertext)
		SELECT id, $2, $3, $4, $5, $6, $7 FROM users WHERE id=$1 AND (can_self_issue_keys OR $2=ANY(legacy_key_group_ids)) FOR UPDATE
		RETURNING id, name, group_id, key_prefix, CASE WHEN revoked THEN 0 ELSE 1 END, created_at`,
		userID, groupID, name, prefix, sha256Bytes(rawKey), nonce, ciphertext,
	).Scan(&info.ID, &info.Name, &info.GroupID, &info.KeyPrefix, &info.Status, &info.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return APIKeyInfo{}, "", ErrKeyIssuanceDisabled
	}
	info.Managed = true
	return info, rawKey, err
}

func (s *Store) ListAPIKeys(ctx context.Context, userID int64) ([]APIKeyInfo, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT k.id,k.name,k.group_id,k.key_prefix,CASE WHEN k.revoked OR k.expires_at<=now() THEN 0 ELSE 1 END,NOT k.revoked,k.created_at,
 EXTRACT(EPOCH FROM k.expires_at)::bigint,COALESCE(g.name,''),COALESCE(g.subscription_provider,'') FROM api_keys k LEFT JOIN groups g ON k.group_id=g.id WHERE k.user_id=$1 ORDER BY k.id`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]APIKeyInfo, 0)
	for rows.Next() {
		var k APIKeyInfo
		var subProv string
		if err := rows.Scan(&k.ID, &k.Name, &k.GroupID, &k.KeyPrefix, &k.Status, &k.Managed, &k.CreatedAt, &k.ExpiresAt, &k.GroupName, &subProv); err != nil {
			return nil, err
		}
		if k.GroupID == -1 {
			k.GroupName = "旧密钥（已隔离）"
		} else if k.GroupID == 0 {
			k.GroupName = "通用渠道"
			k.Platform = "general"
		} else {
			k.Platform = providerToSub2Platform(subProv)
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) RevokeAPIKey(ctx context.Context, userID, keyID int64) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM api_keys WHERE id=$1 AND user_id=$2)`, keyID, userID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `UPDATE request_logs SET api_key_id=NULL WHERE api_key_id=$1`, keyID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM api_keys WHERE id=$1 AND user_id=$2`, keyID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

func (s *Store) LookupAPIKey(ctx context.Context, rawKey string) (keyID, userID, groupID int64, err error) {
	if rawKey == "" {
		return 0, 0, 0, ErrUnauthorized
	}
	err = s.pool.QueryRow(ctx, `SELECT id,user_id,group_id FROM api_keys WHERE key_hash=$1 AND revoked=FALSE AND group_id>=0 AND user_id IS NOT NULL
 AND (expires_at IS NULL OR expires_at>now())`, sha256Bytes(rawKey)).Scan(&keyID, &userID, &groupID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, 0, ErrUnauthorized
	}
	return keyID, userID, groupID, err
}

func (s *Store) CreateChannel(ctx context.Context, name, protocol, baseURL, apiKey, virtualModel, upstreamModel string, expectedVersion *int64, enabled bool) (Channel, int64, error) {
	nonce, ciphertext, err := s.EncryptSecret(apiKey)
	if err != nil {
		return Channel{}, 0, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Channel{}, 0, err
	}
	defer tx.Rollback(ctx)
	var version int64
	if err := tx.QueryRow(ctx, `SELECT version FROM config_revision WHERE singleton FOR UPDATE`).Scan(&version); err != nil {
		return Channel{}, 0, err
	}
	if expectedVersion != nil && version != *expectedVersion {
		return Channel{}, 0, ErrConflict
	}
	var ch Channel
	err = tx.QueryRow(ctx, `INSERT INTO channels (name, protocol, base_url, api_key_nonce, api_key_ciphertext, virtual_model, upstream_model, enabled)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
 RETURNING id,name,protocol,base_url,virtual_model,upstream_model,enabled,created_at`, name, protocol, baseURL, nonce, ciphertext, virtualModel, upstreamModel, enabled).
		Scan(&ch.ID, &ch.Name, &ch.Protocol, &ch.BaseURL, &ch.VirtualModel, &ch.UpstreamModel, &ch.Enabled, &ch.CreatedAt)
	if err != nil {
		return Channel{}, 0, err
	}
	version++
	if _, err := tx.Exec(ctx, `UPDATE config_revision SET version=$1 WHERE singleton`, version); err != nil {
		return Channel{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Channel{}, 0, err
	}
	return ch, version, nil
}

func (s *Store) ListChannels(ctx context.Context) ([]Channel, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, protocol, base_url, virtual_model, upstream_model, enabled, created_at, pool_group_id
		FROM channels WHERE archived_at IS NULL ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Channel, 0)
	for rows.Next() {
		var ch Channel
		if err := rows.Scan(&ch.ID, &ch.Name, &ch.Protocol, &ch.BaseURL, &ch.VirtualModel, &ch.UpstreamModel, &ch.Enabled, &ch.CreatedAt, &ch.poolGroupID); err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (s *Store) channelCandidates(ctx context.Context, endpoint, virtualModel string, groupID int64) ([]Channel, error) {
	protocol := map[string]string{"/v1/chat/completions": "openai", "/v1/responses": "openai_responses", "/v1/messages": "anthropic"}[endpoint]
	if protocol == "" {
		return nil, ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `SELECT id,name,protocol,base_url,api_key_nonce,api_key_ciphertext,virtual_model,upstream_model,enabled,created_at,COALESCE(legacy_channel_id,0)
 FROM channels WHERE enabled AND virtual_model=$1 AND COALESCE(pool_group_id,0)=$3
 AND (pool_group_id IS NULL OR EXISTS(SELECT 1 FROM groups g WHERE g.id=channels.pool_group_id AND g.subscription_enabled))
 AND (protocol=$2 OR ($2='anthropic' AND protocol='gemini') OR ($2='openai' AND protocol='workbuddy')
 OR ($2='openai_responses' AND protocol='codex_subscription'))
 ORDER BY CASE WHEN protocol=$2 THEN 0 ELSE 1 END,id DESC`, virtualModel, protocol, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found := false
	var candidates []Channel
	for rows.Next() {
		found = true
		var channel Channel
		if err := rows.Scan(&channel.ID, &channel.Name, &channel.Protocol, &channel.BaseURL, &channel.nonce, &channel.ciphertext, &channel.VirtualModel, &channel.UpstreamModel, &channel.Enabled, &channel.CreatedAt, &channel.legacyChannelID); err != nil {
			return nil, err
		}
		if isFreeUnpricedProtocol(channel.Protocol) {
			candidates = append(candidates, channel)
		} else if _, err := s.GetPricingForChannel(channel.Protocol, channel.UpstreamModel); err == nil {
			candidates = append(candidates, channel)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(candidates) > 0 {
		return candidates, nil
	}
	if found {
		return nil, ErrNotPriced
	}
	return nil, ErrNotFound
}

// Reserve atomically locks the user row (global lock order: users -> request_logs),
// verifies balance >= reserveMicro, deducts reserveMicro, and writes request_logs + balance_ledger in one tx.
func (s *Store) Reserve(ctx context.Context, p ReserveParams) error {
	if p.ReserveMicro < 0 || strings.TrimSpace(p.RequestID) == "" {
		return errors.New("invalid reserve parameters")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var channelProtocol string
	err = tx.QueryRow(ctx, `SELECT protocol FROM channels WHERE id = $1`, p.ChannelID).Scan(&channelProtocol)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	isFree := isFreeUnpricedProtocol(channelProtocol)
	if isFree {
		if p.ReserveMicro != 0 {
			return errors.New("invalid free reserve parameters")
		}
	} else if p.ReserveMicro <= 0 {
		return errors.New("invalid reserve parameters")
	}

	var bal int64
	err = tx.QueryRow(ctx, `SELECT balance_micro FROM users WHERE id = $1 FOR UPDATE`, p.UserID).Scan(&bal)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !isFree && bal < p.ReserveMicro {
		return ErrInsufficientBalance
	}

	newBal := bal - p.ReserveMicro
	if _, err := tx.Exec(ctx, `UPDATE users SET balance_micro = $1, updated_at = NOW() WHERE id = $2`, newBal, p.UserID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO request_logs (request_id, user_id, api_key_id, channel_id, endpoint, virtual_model, upstream_model, status, reserved_micro, gateway_stream, subscription_account_id, free_protocol)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'RESERVED', $8, $9, $10, $11)`,
		p.RequestID, p.UserID, p.APIKeyID, p.ChannelID, p.Endpoint, p.VirtualModel, p.UpstreamModel, p.ReserveMicro, p.Stream, p.SubscriptionAccountID, isFree,
	); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO balance_ledger (user_id, request_id, kind, delta_micro, balance_after_micro, note)
		VALUES ($1, $2, 'RESERVE', $3, $4, $5)`,
		p.UserID, p.RequestID, -p.ReserveMicro, newBal, p.Endpoint,
	); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Settle atomically settles or refunds a reserved request using the same lock order (users -> request_logs).
// An identical completed outcome returns applied=false. Conflicting outcomes return ErrConflict.
func (s *Store) Settle(ctx context.Context, p SettleParams) (applied bool, balanceAfter int64, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, 0, err
	}
	defer tx.Rollback(ctx)

	var bal int64
	if err := tx.QueryRow(ctx, `SELECT balance_micro FROM users WHERE id = $1 FOR UPDATE`, p.UserID).Scan(&bal); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, 0, ErrNotFound
		}
		return false, 0, err
	}

	var logUserID int64
	var status string
	var legacyReservation, freeProtocol bool
	var reserved, priorCost, input, output, cacheRead, cacheWrite int64
	var priorStatus int
	err = tx.QueryRow(ctx, `SELECT user_id,status,reserved_micro,cost_micro,http_status,input_tokens,output_tokens,cache_read_tokens,cache_write_tokens,legacy_reservation,free_protocol
 FROM request_logs WHERE request_id=$1 FOR UPDATE`, p.RequestID).Scan(&logUserID, &status, &reserved, &priorCost, &priorStatus, &input, &output, &cacheRead, &cacheWrite, &legacyReservation, &freeProtocol)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, bal, ErrNotFound
	}
	if err != nil {
		return false, 0, err
	}
	if logUserID != p.UserID {
		return false, 0, errors.New("request_id user mismatch")
	}
	if freeProtocol && !p.RefundOnly && p.CostMicro != 0 {
		return false, bal, ErrFreeRequestCost
	}
	if legacyReservation {
		if p.review == nil || !validLegacyPosting(p.review.legacyPosting, p.RefundOnly) {
			return false, bal, ErrConflict
		}
	} else if p.review != nil && p.review.legacyPosting != "" {
		return false, bal, ErrConflict
	}
	if p.review != nil {
		p.HTTPStatus = priorStatus
		p.InputTokens, p.OutputTokens = input, output
		p.CacheReadTokens, p.CacheWriteTokens = cacheRead, cacheWrite
		if status == "RESERVED" {
			return false, bal, ErrConflict
		}
	}
	if status == "SETTLED" || status == "REFUNDED" {
		identicalOutcome := p.RefundOnly == (status == "REFUNDED") && p.HTTPStatus == priorStatus && p.CostMicro == priorCost &&
			p.InputTokens == input && p.OutputTokens == output && p.CacheReadTokens == cacheRead && p.CacheWriteTokens == cacheWrite
		if !identicalOutcome {
			return false, bal, ErrConflict
		}
		return false, bal, nil
	}
	if status != "RESERVED" && status != "REVIEW_REQUIRED" {
		return false, bal, ErrConflict
	}

	var finalCost, delta int64
	var newStatus, ledgerKind string
	if p.RefundOnly {
		finalCost = 0
		delta = reserved
		newStatus = "REFUNDED"
		ledgerKind = "FULL_REFUND"
	} else {
		if p.CostMicro < 0 {
			return false, 0, errors.New("negative cost")
		}
		finalCost = p.CostMicro
		delta = reserved - finalCost
		newStatus = "SETTLED"
		switch {
		case delta > 0:
			ledgerKind = "SETTLE_REFUND"
		case delta < 0:
			ledgerKind = "SETTLE_EXTRA"
		default:
			ledgerKind = "SETTLE_EXACT"
		}
	}

	if (delta > 0 && bal > math.MaxInt64-delta) || (delta < 0 && bal < math.MinInt64-delta) {
		return false, bal, errors.New("balance overflow")
	}
	newBal := bal + delta
	if _, err := tx.Exec(ctx, `UPDATE users SET balance_micro = $1, updated_at = NOW() WHERE id = $2`, newBal, p.UserID); err != nil {
		return false, 0, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE request_logs
		SET status = $1, http_status = $2, cost_micro = $3,
		    input_tokens = $4, output_tokens = $5, cache_read_tokens = $6, cache_write_tokens = $7,
		    settled_at = NOW(), elapsed_ms = COALESCE($9,elapsed_ms)
		WHERE request_id = $8`,
		newStatus, p.HTTPStatus, finalCost,
		p.InputTokens, p.OutputTokens, p.CacheReadTokens, p.CacheWriteTokens,
		p.RequestID, p.ElapsedMillis,
	); err != nil {
		return false, 0, err
	}
	var actorID *int64
	note := newStatus
	if p.review != nil {
		actorID = &p.review.actorID
		note = p.review.evidence
		if legacyReservation {
			note = "旧账入账状态 " + p.review.legacyPosting + " | " + note
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO balance_ledger (user_id, request_id, kind, delta_micro, balance_after_micro, note, reconciled_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		p.UserID, p.RequestID, ledgerKind, delta, newBal, note, actorID,
	); err != nil {
		return false, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, 0, err
	}
	return true, newBal, nil
}
