package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

type legacyImportReport struct {
	SubscriptionAccounts        int                             `json:"subscription_accounts"`
	SkippedSubscriptionAccounts int                             `json:"skipped_subscription_accounts"`
	SubscriptionGroups          int                             `json:"subscription_groups_disabled"`
	SkippedSubscriptionMembers  int                             `json:"skipped_subscription_members"`
	SubscriptionRoutes          int                             `json:"subscription_routes"`
	UnpricedSubscriptionRoutes  int                             `json:"unpriced_subscription_routes"`
	SkippedSubscriptionRoutes   int                             `json:"skipped_subscription_routes"`
	SubscriptionRouteReviews    []legacySubscriptionRouteReview `json:"subscription_route_reviews,omitempty"`
	QuarantinedKeys             int                             `json:"quarantined_keys"`
	SkippedKeys                 int                             `json:"skipped_keys"`
	UnownedLegacyKeys           int                             `json:"unowned_legacy_keys"`
	HistoricalBills             int                             `json:"historical_bills"`
	UnlinkedBills               int                             `json:"unlinked_bills"`
	UsageRows                   int                             `json:"usage_rows"`
	UnlinkedUsageRows           int                             `json:"unlinked_usage_rows"`
	Users                       int                             `json:"users"`
	BalanceMicro                int64                           `json:"balance_micro"`
	PendingReservations         int                             `json:"pending_reservations"`
	UnlinkedReservations        int                             `json:"unlinked_reservations"`
	ConflictingReservations     int                             `json:"conflicting_reservations"`
	HeldMicro                   int64                           `json:"held_micro"`
	ChannelRoutes               int                             `json:"channel_routes"`
	SkippedRoutes               int                             `json:"skipped_routes"`
	DryRun                      bool                            `json:"dry_run"`
}

// importLegacy opens a single read-only snapshot. The target is an empty schema, and
// every insert is validated in dry run before it is rolled back.
func (s *Store) importLegacy(ctx context.Context, dsn string, cfg Config, legacyKey, legacyJWT string, apply bool) (legacyImportReport, error) {
	report := legacyImportReport{DryRun: !apply}
	sourceConfig, err := mysql.ParseDSN(dsn)
	if err != nil {
		return report, fmt.Errorf("invalid legacy MySQL connection configuration")
	}
	// Stream rows consistently and represent the old database's Asia/Shanghai timestamps as UTC instants.
	sourceConfig.ParseTime = true
	sourceConfig.Loc = time.FixedZone("Asia/Shanghai", 8*3600)
	source, err := sql.Open("mysql", sourceConfig.FormatDSN())
	if err != nil {
		return report, fmt.Errorf("open legacy database failed")
	}
	defer source.Close()
	snapshot, err := source.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return report, fmt.Errorf("open read-only legacy snapshot failed (%T)", err)
	}
	defer snapshot.Rollback()
	target, err := s.pool.Begin(ctx)
	if err != nil {
		return report, err
	}
	defer target.Rollback(ctx)
	if _, err := target.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext(current_schema() || ':sakura-init'))`); err != nil {
		return report, err
	}
	if _, err := target.Exec(ctx, schemaSQL); err != nil {
		return report, err
	}
	var nonempty bool
	if err := target.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users) OR EXISTS(SELECT 1 FROM channels) OR EXISTS(SELECT 1 FROM api_keys) OR EXISTS(SELECT 1 FROM request_logs) OR EXISTS(SELECT 1 FROM balance_ledger) OR EXISTS(SELECT 1 FROM groups) OR EXISTS(SELECT 1 FROM sessions) OR EXISTS(SELECT 1 FROM legacy_bill_items) OR EXISTS(SELECT 1 FROM subscription_accounts)`).Scan(&nonempty); err != nil {
		return report, err
	}
	if nonempty {
		return report, fmt.Errorf("legacy import requires an empty Sakura destination schema")
	}
	if err := copyLegacyUsers(ctx, snapshot, target, cfg, &report); err != nil {
		return report, err
	}
	if _, err := target.Exec(ctx, `INSERT INTO balance_ledger(id,user_id,kind,delta_micro,balance_after_micro,note)
 SELECT row_number() OVER (ORDER BY id),id,'LEGACY_OPENING',balance_micro,balance_micro,'legacy MySQL balance snapshot' FROM users`); err != nil {
		return report, err
	}
	if err := s.copyLegacyChannels(ctx, snapshot, target, legacyKey, legacyJWT, &report); err != nil {
		return report, err
	}
	if err := s.copyLegacySubscriptionGroups(ctx, snapshot, target, &report); err != nil {
		return report, err
	}
	if err := copyLegacyKeys(ctx, snapshot, target, &report); err != nil {
		return report, err
	}
	if err := copyLegacyUsage(ctx, snapshot, target, &report); err != nil {
		return report, err
	}

	if err := copyLegacyBills(ctx, snapshot, target, &report); err != nil {
		return report, err
	}
	if err := copyLegacyReservations(ctx, snapshot, target, &report); err != nil {
		return report, err
	}

	if apply {
		if report.UnlinkedReservations > 0 || report.ConflictingReservations > 0 {
			return report, fmt.Errorf("legacy import has %d unlinked and %d conflicting reservations", report.UnlinkedReservations, report.ConflictingReservations)
		}
		for _, table := range []string{"users", "channels", "api_keys", "balance_ledger", "groups", "subscription_accounts"} {
			var restart int64
			if err := target.QueryRow(ctx, "SELECT GREATEST(COALESCE(max(id),0),0)+1 FROM "+table).Scan(&restart); err != nil {
				return report, err
			}
			if _, err := target.Exec(ctx, fmt.Sprintf("ALTER SEQUENCE %s_id_seq RESTART WITH %d", table, restart)); err != nil {
				return report, err
			}
		}
	}
	if report.ChannelRoutes > 0 || report.SubscriptionGroups > 0 {
		if _, err := target.Exec(ctx, `UPDATE config_revision SET version=1 WHERE singleton`); err != nil {
			return report, err
		}
	}
	if apply {
		return report, target.Commit(ctx)
	}
	return report, nil
}

func copyLegacyUsers(ctx context.Context, source *sql.Tx, target pgx.Tx, cfg Config, report *legacyImportReport) error {
	users, err := source.QueryContext(ctx, `SELECT id,username,password_hash,role,balance_micro,created_at FROM sys_user
 WHERE status=1 AND tenant_id=1 AND role IN ('USER','ADMIN','SUPER_ADMIN') ORDER BY id`)
	if err != nil {
		return fmt.Errorf("read legacy users failed (%T)", err)
	}
	defer users.Close()
	for users.Next() {
		var id, balance int64
		var username, hash, role string
		var createdAt sql.NullTime
		if err := users.Scan(&id, &username, &hash, &role, &balance, &createdAt); err != nil {
			return fmt.Errorf("decode legacy user failed (%T)", err)
		}
		if role == "SUPER_ADMIN" && username == "@sakura-env-admin" {
			opt, err := bcrypt.GenerateFromPassword([]byte(cfg.AdminPassword), bcrypt.DefaultCost)
			if err != nil {
				return fmt.Errorf("invalid bootstrap password")
			}
			username, hash = cfg.AdminUsername, string(opt)
		} else if _, err := bcrypt.Cost([]byte(hash)); err != nil {
			return fmt.Errorf("legacy user %d has an unsupported password hash", id)
		}
		if role == "SUPER_ADMIN" && !strings.EqualFold(username, cfg.AdminUsername) {
			return fmt.Errorf("legacy super administrator does not match configured account")
		}
		if _, err := target.Exec(ctx, `INSERT INTO users(id,username,password_hash,role,balance_micro,created_at,can_self_issue_keys)
  VALUES($1,$2,$3,$4,$5,COALESCE($6,now()),FALSE)`, id, username, hash, role, balance, createdAt); err != nil {
			return fmt.Errorf("inserting legacy user %d failed (%T)", id, err)
		}
		report.Users++
		report.BalanceMicro += balance
	}
	if err := users.Err(); err != nil {
		return fmt.Errorf("read legacy users failed (%T)", err)
	}
	var count, balance int64
	if err := target.QueryRow(ctx, `SELECT count(*),COALESCE(sum(balance_micro),0) FROM users`).Scan(&count, &balance); err != nil {
		return err
	}
	if count != int64(report.Users) || balance != report.BalanceMicro {
		return fmt.Errorf("legacy user balances do not reconcile")
	}
	return nil
}

func (s *Store) copyLegacyChannels(ctx context.Context, source *sql.Tx, target pgx.Tx, legacyKey, legacyJWT string, report *legacyImportReport) error {
	rows, err := source.QueryContext(ctx, `SELECT r.id,c.id,c.name,c.protocol,c.base_url,m.name,r.upstream_model,k.cipher,
 COALESCE(JSON_UNQUOTE(JSON_EXTRACT(c.extra,'$.apiKeyInQuery')),'false')
 FROM model_route r JOIN channel c ON c.id=r.channel_id JOIN virtual_model m ON m.id=r.virtual_model_id
 LEFT JOIN gateway_account_channel a ON a.channel_id=c.id
 LEFT JOIN channel_key k ON k.channel_id=c.id AND k.label='gateway-managed' AND k.status=1
 WHERE c.status=1 AND r.enabled=1 AND m.status=1 AND a.account_id IS NULL ORDER BY r.id`)
	if err != nil {
		return fmt.Errorf("read legacy direct channels failed (%T)", err)
	}
	defer rows.Close()
	seen := map[int64]bool{}
	for rows.Next() {
		var routeID, channelID int64
		var name, protocol, base, virtual, upstream, queryAuth string
		var blob []byte
		if err := rows.Scan(&routeID, &channelID, &name, &protocol, &base, &virtual, &upstream, &blob, &queryAuth); err != nil {
			return fmt.Errorf("decode legacy route failed (%T)", err)
		}
		if seen[routeID] {
			return fmt.Errorf("multiple active credentials for legacy route %d", routeID)
		}
		seen[routeID] = true
		protocol, err = normalizeProtocol(protocol)
		if err != nil || queryAuth == "true" || queryAuth == "1" || len(blob) == 0 {
			report.SkippedRoutes++
			continue
		}
		if _, err := parseUpstreamBase(base); err != nil {
			report.SkippedRoutes++
			continue
		}
		old, err := newLegacyCipher(legacyKey, legacyJWT)
		if err != nil {
			return err
		}
		plaintext, err := decryptLegacy(old, blob, fmt.Sprintf("channel:%d", channelID))
		if err != nil {
			return fmt.Errorf("legacy channel %d failed credential verification", channelID)
		}
		nonce, ciphertext, err := s.EncryptSecret(plaintext)
		if err != nil {
			return err
		}
		if _, err := target.Exec(ctx, `INSERT INTO channels(id,name,protocol,base_url,api_key_nonce,api_key_ciphertext,virtual_model,upstream_model,enabled,legacy_channel_id)
  VALUES($1,$2,$3,$4,$5,$6,$7,$8,TRUE,$9)`, routeID, name, protocol, base, nonce, ciphertext, virtual, upstream, channelID); err != nil {
			return fmt.Errorf("inserting legacy route %d failed (%T)", routeID, err)
		}
		report.ChannelRoutes++
	}
	return rows.Err()
}

// Preserve key identity for usage joins without importing an unverified grant or a usable secret.
func copyLegacyKeys(ctx context.Context, source *sql.Tx, target pgx.Tx, report *legacyImportReport) error {
	rows, err := source.QueryContext(ctx, `SELECT k.id,k.owner_user_id,k.name,k.key_prefix,k.expires_at,k.created_at,
 JSON_OBJECT('group_id',k.group_id,'allowed_models',k.allowed_models,'rpm_limit',k.rpm_limit,'tpm_limit',k.tpm_limit,
 'daily_quota_micro',k.daily_quota_micro,'owner_user_id',k.owner_user_id,'account_id',m.account_id,'account_provider',m.account_group,
 'ip_allow',m.ip_allow,'ip_deny',m.ip_deny,'spend_total',m.spend_total,'spend_5h',m.spend_5h,'spend_1d',m.spend_1d,'spend_7d',m.spend_7d,
 'group_bindings', (SELECT JSON_ARRAYAGG(g.group_id) FROM gateway_client_key_group g WHERE g.key_id=k.id))
 FROM api_key k LEFT JOIN gateway_client_key m ON m.key_id=k.id WHERE k.tenant_id=1 ORDER BY k.id`)
	if err != nil {
		return fmt.Errorf("read legacy API keys failed (%T)", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var owner sql.NullInt64
		var name, prefix string
		var expires, created sql.NullTime
		var options []byte
		if err := rows.Scan(&id, &owner, &name, &prefix, &expires, &created, &options); err != nil {
			return fmt.Errorf("decode legacy API key failed (%T)", err)
		}
		random, err := randomHex(32)
		if err != nil {
			return err
		}
		var linked *int64
		if err := target.QueryRow(ctx, `INSERT INTO api_keys(id,user_id,group_id,name,key_prefix,key_hash,revoked,expires_at,created_at,legacy_key_options)
 VALUES($1,(SELECT id FROM users WHERE id=$2),-1,$3,$4,$5,TRUE,$6,COALESCE($7,now()),$8::jsonb) RETURNING user_id`,
			id, owner, name, prefix, sha256Bytes(random), expires, created, options).Scan(&linked); err != nil {
			return fmt.Errorf("inserting legacy API key %d failed (%T)", id, err)
		}
		report.QuarantinedKeys++
		if linked == nil {
			report.UnownedLegacyKeys++
		}
	}
	return rows.Err()
}

func copyLegacyUsage(ctx context.Context, source *sql.Tx, target pgx.Tx, report *legacyImportReport) error {
	rows, err := source.QueryContext(ctx, `SELECT l.request_id,l.api_key_id,COALESCE(l.inbound_endpoint,''),l.virtual_model,COALESCE(l.upstream_model,''),
  l.status_code,l.cost_micro,COALESCE(l.uncached_input_tokens,l.input_tokens),l.output_tokens,l.cached_tokens,COALESCE(l.cache_creation_tokens,0),l.created_at
 FROM relay_log l WHERE l.tenant_id=1 ORDER BY l.id`)
	if err != nil {
		return fmt.Errorf("read legacy usage failed (%T)", err)
	}
	defer rows.Close()
	for rows.Next() {
		var requestID, endpoint, model, upstream string
		var keyID sql.NullInt64
		var cost, input, output, cacheRead, cacheWrite int64
		var status int
		var created time.Time
		if err := rows.Scan(&requestID, &keyID, &endpoint, &model, &upstream, &status, &cost, &input, &output, &cacheRead, &cacheWrite, &created); err != nil {
			return fmt.Errorf("decode legacy usage failed (%T)", err)
		}
		var linkedOwner *int64
		err := target.QueryRow(ctx, `INSERT INTO request_logs(request_id,user_id,api_key_id,endpoint,virtual_model,upstream_model,status,http_status,cost_micro,input_tokens,output_tokens,cache_read_tokens,cache_write_tokens,created_at,settled_at)
 SELECT $1,k.user_id,k.id,$3,$4,$5,'SETTLED',$6,$7,$8,$9,$10,$11,$12,$12
 FROM (SELECT $2::bigint AS key_id) source LEFT JOIN api_keys k ON k.id=source.key_id RETURNING user_id`,
			requestID, keyID, endpoint, model, upstream, status, cost, input, output, cacheRead, cacheWrite, created).Scan(&linkedOwner)
		if err != nil {
			return fmt.Errorf("inserting legacy request usage failed (%T)", err)
		}
		report.UsageRows++
		if linkedOwner == nil {
			report.UnlinkedUsageRows++
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read legacy usage failed (%T)", err)
	}
	return nil
}

// Java reports the posted balance before subtracting active holds. Go records each
// imported active hold as a debit against that opening balance.
func copyLegacyReservations(ctx context.Context, source *sql.Tx, target pgx.Tx, report *legacyImportReport) error {
	rows, err := source.QueryContext(ctx, `SELECT q.request_id,q.api_key_id,q.amount_micro,q.created_at,
 q.created_at > CURRENT_TIMESTAMP(3) - INTERVAL 2 HOUR
 FROM quota_reservation q WHERE q.tenant_id=1 AND q.status='RESERVED' ORDER BY q.id`)
	if err != nil {
		return fmt.Errorf("read legacy reservations failed (%T)", err)
	}
	defer rows.Close()
	for rows.Next() {
		var requestID string
		var keyID, amount int64
		var active bool
		var created time.Time
		if err := rows.Scan(&requestID, &keyID, &amount, &created, &active); err != nil || amount < 0 {
			return fmt.Errorf("invalid legacy reservation (%T)", err)
		}
		var owner int64
		if err := target.QueryRow(ctx, `SELECT user_id FROM api_keys WHERE id=$1 AND user_id IS NOT NULL`, keyID).Scan(&owner); err != nil {
			if err == pgx.ErrNoRows {
				report.UnlinkedReservations++
				continue
			}
			return err
		}
		reason := "legacy_reservation_pending"
		if !active {
			amount = 0
			reason = "legacy_reservation_expired"
		}
		tag, err := target.Exec(ctx, `INSERT INTO request_logs(request_id,user_id,api_key_id,endpoint,virtual_model,upstream_model,status,http_status,reserved_micro,review_reason,created_at,legacy_reservation)
 VALUES($1,$2,$3,'','','','REVIEW_REQUIRED',503,$4,$5,$6,TRUE) ON CONFLICT (request_id) DO NOTHING`, requestID, owner, keyID, amount, reason, created)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			tag, err := target.Exec(ctx, `UPDATE request_logs SET status='REVIEW_REQUIRED', reserved_micro=$4,legacy_reservation=TRUE,
 review_reason=$5, observed_cost_micro=cost_micro, cost_micro=0, settled_at=NULL
 WHERE request_id=$1 AND user_id=$2 AND api_key_id=$3 AND status='SETTLED'`, requestID, owner, keyID, amount, reason)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				report.ConflictingReservations++
				continue
			}
		}
		var balance int64
		if err := target.QueryRow(ctx, `UPDATE users SET balance_micro=balance_micro-$2 WHERE id=$1 RETURNING balance_micro`, owner, amount).Scan(&balance); err != nil {
			return err
		}
		// Explicit IDs leave the sequence untouched when validating against an existing empty target.
		ledgerID := int64(report.Users + report.PendingReservations + 1)
		if _, err := target.Exec(ctx, `INSERT INTO balance_ledger(id,user_id,request_id,kind,delta_micro,balance_after_micro,note)
 VALUES($1,$2,$3,'RESERVE',$4,$5,$6)`, ledgerID, owner, requestID, -amount, balance, reason); err != nil {
			return err
		}
		report.PendingReservations++
		report.HeldMicro += amount
	}
	return rows.Err()
}
