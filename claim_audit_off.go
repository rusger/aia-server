package main

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"strings"
)

// A270 (29.11.2026): server-side kill switch for the app's claim audit.
//
// The app runs claim_audit only for non-ru/en answers, and only after its
// deterministic check came back clean (my_first_app chatgpt_service.dart
// validateAll :3305–3333). Three read-only audits of zh answers (28–29.11)
// found the resulting violations false in 101 of 111 checkable claims, and the
// paid grounding_fix they trigger rewrote answers for the worse — once
// dropping a self-harm safety line. With the switch on, the proxy answers a
// claim_audit call at once with an empty claim list and never calls OpenAI:
// the app logs claim_audit_clean (:2614–2617) and ships the answer as the
// model wrote it — no strip, no grounding_fix, no cut. ru/en are untouched
// (they never send claim_audit).
//
//	CLAIM_AUDIT_OFF  off by default; "on" / "1" / "true" / "yes" turns it on.
var claimAuditOff = claimAuditOffOn(os.Getenv("CLAIM_AUDIT_OFF"))

func claimAuditOffOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "1", "true", "yes":
		return true
	}
	return false
}

// claimAuditOffReply: the canned reply — valid JSON the app parses as an empty
// claim list (not a refusal: no refusal words, see _callChatGPTProxy :805–822).
const claimAuditOffReply = `{"claims":[]}`

// claimAuditOffTag marks a switched-off call in model_watch_events. It is not
// in modelWatchTags, so the model comparison never counts it; the report shows
// it on its own line (modelWatchOffLine).
const claimAuditOffTag = "claim_audit_off"

// claimAuditKilled: whether this call is answered by the switch.
func claimAuditKilled(on bool, callType, rawCallType string) bool {
	return on && isClaimAuditCall(callType, rawCallType)
}

// recordClaimAuditOff: one row per switched-off call, so the watchdog can say
// the switch is on and how many answers went out unchecked.
func recordClaimAuditOff(clientModel string) {
	if analyticsDB == nil {
		return
	}
	go func() {
		if err := ensureModelWatchTable(); err != nil {
			return
		}
		if _, err := analyticsDB.Exec(`INSERT INTO model_watch_events (tag, client_model, upstream_model, status, json_ok, items)
			VALUES (?, ?, 'off', 'off', -1, 0)`, claimAuditOffTag, clientModel); err != nil {
			log.Printf("⚠️ claim_audit_off record: %v", err)
		}
	}()
}

// modelWatchOffLine: the report line while the switch answers calls.
func modelWatchOffLine(db *sql.DB, hours int) (string, error) {
	var n int
	var first, last *string
	if err := db.QueryRow(`SELECT count(*), min(created_at), max(created_at) FROM model_watch_events
		WHERE tag = ? AND created_at >= datetime('now', ?)`, claimAuditOffTag, fmt.Sprintf("-%d hours", hours)).Scan(&n, &first, &last); err != nil || n == 0 {
		return "", err
	}
	return fmt.Sprintf("выключатель CLAIM_AUDIT_OFF: %d вызовов claim_audit отданы пустым списком без OpenAI (%s — %s UTC) — проверка утверждений не-ru/en не работает, ответы уходят без правки\n",
		n, *first, *last), nil
}
