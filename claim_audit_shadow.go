package main

import (
	"database/sql"
	"fmt"
	"log"
	"os"
)

// A270 (29.11.2026, owner 00:52 via the coordinator): SHADOW mode of the
// claim audit. The proxy still calls the model for claim_audit exactly as now,
// keeps the request's answer text and the model's claim list in
// claim_audit_shadow for offline review, and answers the app with an empty
// claim list — the user gets the model's answer untouched (no strip, no paid
// grounding_fix, no cut; see claim_audit_off.go for the app side). The
// validator lives in the app, so «what the check would have found» is
// computed offline: a dart test in my_first_app runs the app's validator on
// these rows joined to ai_guard_corpus.fact_basis by answer_id, plus agent
// labelling.
//
//	CLAIM_AUDIT_SHADOW  off by default; "on"/"1"/"true"/"yes" turns it on.
//	CLAIM_AUDIT_OFF wins over it (no model call at all).
//
// Disk (box root must stay ≥ 9100 MB): each field is clamped to
// claimAuditShadowFieldBytes and the table keeps at most
// claimAuditShadowMaxRows rows and claimAuditShadowDays days — a hard bound of
// 2 × 12 KiB × 3000 ≈ 72 MB; the expected size is in the task file.
var claimAuditShadow = claimAuditOffOn(os.Getenv("CLAIM_AUDIT_SHADOW"))

const (
	claimAuditShadowFieldBytes = 12 << 10
	claimAuditShadowMaxRows    = 3000
	claimAuditShadowDays       = 21
)

// ensureClaimAuditShadowTable: idempotent (IF NOT EXISTS), run per write —
// a shadow call is one row, the cost is nothing next to the model call.
func ensureClaimAuditShadowTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS claim_audit_shadow (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			answer_id TEXT DEFAULT '',
			client_model TEXT DEFAULT '',
			upstream_model TEXT DEFAULT '',
			finish_reason TEXT DEFAULT '',
			prompt_tokens INTEGER DEFAULT 0,
			completion_tokens INTEGER DEFAULT 0,
			input TEXT DEFAULT '',
			reply TEXT DEFAULT ''
		);
		CREATE INDEX IF NOT EXISTS idx_claim_audit_shadow_created ON claim_audit_shadow(created_at);
		CREATE INDEX IF NOT EXISTS idx_claim_audit_shadow_answer ON claim_audit_shadow(answer_id);`)
	return err
}

// claimAuditShadowed: whether this call runs in shadow (model called, reply
// kept, the app gets an empty list).
func claimAuditShadowed(shadow, off bool, callType, rawCallType string) bool {
	return shadow && !off && isClaimAuditCall(callType, rawCallType)
}

type claimAuditShadowRow struct {
	answerID, clientModel, upstreamModel, finishReason string
	promptTokens, completionTokens                     int
	input, reply                                       string
}

// writeClaimAuditShadow stores one row and enforces the caps. Synchronous —
// callers run it in a goroutine.
func writeClaimAuditShadow(db *sql.DB, r claimAuditShadowRow) error {
	if db == nil {
		return nil
	}
	if err := ensureClaimAuditShadowTable(db); err != nil {
		return err
	}
	if _, err := db.Exec(`INSERT INTO claim_audit_shadow (answer_id, client_model, upstream_model, finish_reason,
		prompt_tokens, completion_tokens, input, reply) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		clampAnswerID(r.answerID), r.clientModel, r.upstreamModel, r.finishReason, r.promptTokens, r.completionTokens,
		clampBytes(r.input, claimAuditShadowFieldBytes), clampBytes(r.reply, claimAuditShadowFieldBytes)); err != nil {
		return err
	}
	if _, err := db.Exec(`DELETE FROM claim_audit_shadow WHERE created_at < datetime('now', ?)`,
		fmt.Sprintf("-%d days", claimAuditShadowDays)); err != nil {
		return err
	}
	_, err := db.Exec(`DELETE FROM claim_audit_shadow WHERE id <= (SELECT id FROM claim_audit_shadow ORDER BY id DESC LIMIT 1 OFFSET ?)`,
		claimAuditShadowMaxRows)
	return err
}

func recordClaimAuditShadow(r claimAuditShadowRow) {
	go func() {
		if err := writeClaimAuditShadow(analyticsDB, r); err != nil {
			log.Printf("⚠️ claim_audit_shadow: %v", err)
		}
	}()
}

// modelWatchShadowLine: the watchdog line while shadow mode keeps rows.
func modelWatchShadowLine(db *sql.DB, hours int) (string, error) {
	var tables int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='claim_audit_shadow'`).Scan(&tables); err != nil || tables == 0 {
		return "", err
	}
	var n, all int
	var first, last sql.NullString
	var bytes sql.NullInt64
	if err := db.QueryRow(`SELECT (SELECT count(*) FROM claim_audit_shadow WHERE created_at >= datetime('now', ?)),
		count(*), min(created_at), max(created_at), sum(length(CAST(input AS BLOB)) + length(CAST(reply AS BLOB))) FROM claim_audit_shadow`,
		fmt.Sprintf("-%d hours", hours)).Scan(&n, &all, &first, &last, &bytes); err != nil || all == 0 {
		return "", err
	}
	return fmt.Sprintf("теневой claim_audit (CLAIM_AUDIT_SHADOW): за %d ч %d вызовов — приложению пустой список, ответы уходят без правки; в таблице %d строк (%s — %s UTC), %.1f МБ текста (потолок %d строк / %d дней)\n",
		hours, n, all, first.String, last.String, float64(bytes.Int64)/(1<<20), claimAuditShadowMaxRows, claimAuditShadowDays), nil
}
