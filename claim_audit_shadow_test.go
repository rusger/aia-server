package main

import (
	"strings"
	"testing"
)

func TestClaimAuditShadowSwitch(t *testing.T) {
	if claimAuditOffOn("") {
		t.Fatal("shadow must be off by default")
	}
	if !claimAuditShadowed(true, false, "claim_audit", "") || !claimAuditShadowed(true, false, "chatgpt", "claim_audit") {
		t.Fatal("shadow on: claim_audit runs in shadow")
	}
	if claimAuditShadowed(false, false, "claim_audit", "claim_audit") {
		t.Fatal("shadow off: the app gets the real reply")
	}
	if claimAuditShadowed(true, true, "claim_audit", "claim_audit") {
		t.Fatal("CLAIM_AUDIT_OFF wins: no model call, nothing to keep")
	}
	for _, ct := range []string{"chatgpt", "grounding_fix", "highlights"} {
		if claimAuditShadowed(true, false, ct, ct) {
			t.Fatalf("%s must never be shadowed", ct)
		}
	}
}

func TestClaimAuditShadowWriteAndCaps(t *testing.T) {
	setupModelWatchDB(t)
	big := strings.Repeat("я", claimAuditShadowFieldBytes) // 2 bytes a rune → over the cap
	if err := writeClaimAuditShadow(analyticsDB, claimAuditShadowRow{answerID: "a1", clientModel: "gpt-4o-mini",
		upstreamModel: "gpt-6-luna", finishReason: "stop", promptTokens: 10, completionTokens: 5,
		input: big, reply: `{"claims":[{"type":"position"}]}`}); err != nil {
		t.Fatal(err)
	}
	var in, reply, aid string
	analyticsDB.QueryRow(`SELECT answer_id, input, reply FROM claim_audit_shadow`).Scan(&aid, &in, &reply)
	if aid != "a1" || len(in) > claimAuditShadowFieldBytes || reply != `{"claims":[{"type":"position"}]}` {
		t.Fatalf("row: %q %d bytes %q", aid, len(in), reply)
	}
	// older than the day cap is pruned on the next write
	analyticsDB.Exec(`INSERT INTO claim_audit_shadow (created_at, answer_id) VALUES (datetime('now', '-30 days'), 'old')`)
	// the row cap keeps only the newest claimAuditShadowMaxRows
	tx, _ := analyticsDB.Begin()
	for i := 0; i < claimAuditShadowMaxRows+5; i++ {
		tx.Exec(`INSERT INTO claim_audit_shadow (answer_id) VALUES ('bulk')`)
	}
	tx.Commit()
	if err := writeClaimAuditShadow(analyticsDB, claimAuditShadowRow{answerID: "last"}); err != nil {
		t.Fatal(err)
	}
	var n, old, last int
	analyticsDB.QueryRow(`SELECT count(*), sum(answer_id='old'), sum(answer_id='last') FROM claim_audit_shadow`).Scan(&n, &old, &last)
	if n != claimAuditShadowMaxRows || old != 0 || last != 1 {
		t.Fatalf("rows=%d old=%d last=%d, want %d/0/1", n, old, last, claimAuditShadowMaxRows)
	}
}

func TestModelWatchShadowLine(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	if line, err := modelWatchShadowLine(analyticsDB, 24); err != nil || line != "" {
		t.Fatalf("no table → no line: %q %v", line, err)
	}
	writeClaimAuditShadow(analyticsDB, claimAuditShadowRow{answerID: "a", input: "text", reply: `{"claims":[]}`})
	writeClaimAuditShadow(analyticsDB, claimAuditShadowRow{answerID: "b", input: "text", reply: `{"claims":[]}`})
	text, _, err := modelWatchReport(analyticsDB, 24)
	if err != nil || !strings.Contains(text, "теневой claim_audit (CLAIM_AUDIT_SHADOW): за 24 ч 2 вызовов") {
		t.Fatalf("report:\n%s", text)
	}
}
