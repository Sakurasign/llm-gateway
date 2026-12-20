package main

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const legacyBillsSchema = `
CREATE TABLE IF NOT EXISTS legacy_bill_items (
 id BIGINT PRIMARY KEY,
 bill_number TEXT NOT NULL,
 request_id TEXT NOT NULL UNIQUE,
 user_id BIGINT REFERENCES users(id),
 virtual_model TEXT NOT NULL,
 source_channel_id BIGINT,
 amount_micro BIGINT NOT NULL,
 usage_source TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL
);
`

// Bills document past charges. The imported opening balance already reflects them.
func copyLegacyBills(ctx context.Context, source *sql.Tx, target pgx.Tx, report *legacyImportReport) error {
	rows, err := source.QueryContext(ctx, `SELECT b.id,b.bill_no,b.request_id,b.virtual_model,b.channel_id,
 b.amount_micro,b.usage_source,b.created_at,k.owner_user_id FROM bill_item b
 LEFT JOIN relay_log l ON l.request_id=b.request_id AND l.tenant_id=b.tenant_id
 LEFT JOIN api_key k ON k.id=l.api_key_id AND k.tenant_id=l.tenant_id
 WHERE b.tenant_id=1 ORDER BY b.id`)
	if err != nil {
		return fmt.Errorf("read legacy bill items failed (%T)", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, amount int64
		var number, requestID, model, usageSource string
		var sourceChannel, owner sql.NullInt64
		var created time.Time
		if err := rows.Scan(&id, &number, &requestID, &model, &sourceChannel, &amount, &usageSource, &created, &owner); err != nil {
			return fmt.Errorf("decode legacy bill item failed (%T)", err)
		}
		var linked *int64
		if err := target.QueryRow(ctx, `INSERT INTO legacy_bill_items(id,bill_number,request_id,user_id,virtual_model,source_channel_id,amount_micro,usage_source,created_at)
 VALUES($1,$2,$3,(SELECT id FROM users WHERE id=$4),$5,$6,$7,$8,$9) RETURNING user_id`,
			id, number, requestID, owner, model, sourceChannel, amount, usageSource, created).Scan(&linked); err != nil {
			return fmt.Errorf("insert legacy bill item %d failed (%T)", id, err)
		}
		report.HistoricalBills++
		if linked == nil {
			report.UnlinkedBills++
		}
	}
	return rows.Err()
}
