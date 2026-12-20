package main

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Keep account bindings for legacy negative-ID routes created by older builds.
const legacySubscriptionSchema = `
ALTER TABLE groups ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE groups ADD COLUMN IF NOT EXISTS legacy_group_options JSONB;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS enabled BOOLEAN NOT NULL DEFAULT TRUE;
CREATE TABLE IF NOT EXISTS legacy_subscription_route_accounts (
 channel_id BIGINT REFERENCES channels(id),
 account_id BIGINT REFERENCES subscription_accounts(id),
 PRIMARY KEY(channel_id,account_id)
);
`

type legacySubscriptionRouteReview struct {
	GroupID   int64    `json:"group_id"`
	Model     string   `json:"model"`
	Reason    string   `json:"reason"`
	Upstreams []string `json:"upstream_models"`
}

func (s *Store) copyLegacySubscriptionGroups(ctx context.Context, source *sql.Tx, target pgx.Tx, report *legacyImportReport) error {
	// Upstream identities, secrets and memberships are recreated through OAuth.
	if err := source.QueryRowContext(ctx, `SELECT count(*) FROM gateway_upstream_account WHERE provider IN ('WORKBUDDY','CODEX_SUBSCRIPTION')`).Scan(&report.SkippedSubscriptionAccounts); err != nil {
		return fmt.Errorf("count legacy subscriptions failed (%T)", err)
	}
	groups, err := source.QueryContext(ctx, `SELECT id,name,account_provider,automatic,enabled,sort_order,routing_mode
 FROM api_group WHERE tenant_id=1 AND account_provider IN ('WORKBUDDY','CODEX_SUBSCRIPTION') ORDER BY id`)
	if err != nil {
		return fmt.Errorf("read legacy subscription groups failed (%T)", err)
	}
	providers := make(map[int64]string)
	for groups.Next() {
		var id, sortOrder int64
		var name, provider, mode string
		var automatic, enabled bool
		if err := groups.Scan(&id, &name, &provider, &automatic, &enabled, &sortOrder, &mode); err != nil {
			groups.Close()
			return fmt.Errorf("decode legacy subscription group failed (%T)", err)
		}
		options := map[string]any{"automatic": automatic, "enabled": enabled, "sort_order": sortOrder, "routing_mode": mode}
		if _, err := target.Exec(ctx, `INSERT INTO groups(id,name,subscription_provider,subscription_enabled,legacy_group_options)
 VALUES($1,$2,$3,FALSE,$4)`, id, name, strings.ToLower(provider), options); err != nil {
			groups.Close()
			return err
		}
		providers[id] = strings.ToLower(provider)
		report.SubscriptionGroups++
	}
	err = groups.Err()
	groups.Close()
	if err != nil {
		return err
	}
	type scope struct {
		groupID int64
		realm   string
	}
	// Account IDs are used only to compare the old route scope to the old group scope.
	members, err := source.QueryContext(ctx, `SELECT g.id,a.id,a.realm FROM api_group g JOIN gateway_upstream_account a ON a.provider=g.account_provider
 LEFT JOIN gateway_account_group_member m ON m.group_id=g.id AND m.account_id=a.id
 WHERE g.tenant_id=1 AND g.account_provider IN ('WORKBUDDY','CODEX_SUBSCRIPTION') AND (g.automatic OR m.account_id IS NOT NULL)`)
	if err != nil {
		return fmt.Errorf("read legacy subscription group members failed (%T)", err)
	}
	scopes := make(map[scope]map[int64]bool)
	for members.Next() {
		var groupID, accountID int64
		var realm string
		if err := members.Scan(&groupID, &accountID, &realm); err != nil {
			members.Close()
			return err
		}
		report.SkippedSubscriptionMembers++
		if providers[groupID] == codexProtocol {
			if realm == "api" {
				continue
			}
			realm = ""
		}
		k := scope{groupID, realm}
		if scopes[k] == nil {
			scopes[k] = make(map[int64]bool)
		}
		scopes[k][accountID] = true
	}
	err = members.Err()
	members.Close()
	if err != nil {
		return err
	}
	routes, err := source.QueryContext(ctx, `SELECT g.id,g.name,a.id,m.name,r.upstream_model,c.protocol FROM api_group g
 JOIN gateway_upstream_account a ON a.provider=g.account_provider
 LEFT JOIN gateway_account_group_member assoc ON assoc.group_id=g.id AND assoc.account_id=a.id
 JOIN gateway_account_channel ac ON ac.account_id=a.id JOIN channel c ON c.id=ac.channel_id
 JOIN model_route r ON r.channel_id=ac.channel_id JOIN virtual_model m ON m.id=r.virtual_model_id
 WHERE g.tenant_id=1 AND g.account_provider IN ('WORKBUDDY','CODEX_SUBSCRIPTION') AND (g.automatic OR assoc.account_id IS NOT NULL)
 AND c.status=1 AND r.enabled=1 AND m.status=1 ORDER BY g.id,m.name,r.id`)
	if err != nil {
		return fmt.Errorf("read legacy subscription model mappings failed (%T)", err)
	}
	defer routes.Close()
	type routeKey struct {
		groupID int64
		model   string
	}
	type route struct {
		name             string
		oldUpstreams     map[string]bool
		matched          map[string]map[int64]bool
		protocolMismatch bool
	}
	groupsByModel := make(map[routeKey]*route)
	var ordered []routeKey
	for routes.Next() {
		var k routeKey
		var name, upstream, protocol string
		var accountID int64
		if err := routes.Scan(&k.groupID, &name, &accountID, &k.model, &upstream, &protocol); err != nil {
			return err
		}
		r := groupsByModel[k]
		if r == nil {
			r = &route{name: name, oldUpstreams: make(map[string]bool), matched: make(map[string]map[int64]bool)}
			groupsByModel[k] = r
			ordered = append(ordered, k)
		}
		r.oldUpstreams[upstream] = true
		if !strings.EqualFold(protocol, providers[k.groupID]) {
			r.protocolMismatch = true
			continue
		}
		realm := subscriptionRealmForModel(providers[k.groupID], upstream)
		if scopes[scope{k.groupID, realm}][accountID] {
			if r.matched[upstream] == nil {
				r.matched[upstream] = make(map[int64]bool)
			}
			r.matched[upstream][accountID] = true
		}
	}
	if err := routes.Err(); err != nil {
		return err
	}
	// Use normal pool route IDs without advancing the sequence in a dry run.
	var id int64
	if err := target.QueryRow(ctx, `SELECT GREATEST(COALESCE(MAX(id),0),0) FROM channels`).Scan(&id); err != nil {
		return err
	}
	for _, k := range ordered {
		r := groupsByModel[k]
		provider := providers[k.groupID]
		var upstream, reason string
		switch {
		case len(r.oldUpstreams) > 1:
			reason = "conflicting_upstreams"
		case r.protocolMismatch:
			reason = "protocol_mismatch"
		case len(r.matched) == 0:
			reason = "no_matching_region"
		default:
			for upstream = range r.matched {
				realm := subscriptionRealmForModel(provider, upstream)
				if len(r.matched[upstream]) != len(scopes[scope{k.groupID, realm}]) {
					reason = "account_specific_mapping"
				}
			}
		}
		if reason != "" {
			review := legacySubscriptionRouteReview{GroupID: k.groupID, Model: k.model, Reason: reason}
			for oldUpstream := range r.oldUpstreams {
				review.Upstreams = append(review.Upstreams, oldUpstream)
			}
			slices.Sort(review.Upstreams)
			report.SubscriptionRouteReviews = append(report.SubscriptionRouteReviews, review)
			report.SkippedSubscriptionRoutes++
			continue
		}
		if !isFreeUnpricedProtocol(provider) {
			if _, err := s.GetPricing(upstream); err != nil {
				report.UnpricedSubscriptionRoutes++
				report.SubscriptionRouteReviews = append(report.SubscriptionRouteReviews, legacySubscriptionRouteReview{
					GroupID: k.groupID, Model: k.model, Reason: "unpriced", Upstreams: []string{upstream},
				})
			}
		}
		id++
		if _, err := target.Exec(ctx, `INSERT INTO channels(id,name,protocol,base_url,api_key_nonce,api_key_ciphertext,virtual_model,upstream_model,pool_group_id)
 VALUES($1,$2,$3,'','\x'::bytea,'\x'::bytea,$4,$5,$6)`, id, r.name, provider, k.model, upstream, k.groupID); err != nil {
			return err
		}
		report.SubscriptionRoutes++
	}
	return nil
}
