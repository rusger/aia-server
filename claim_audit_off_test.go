package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClaimAuditOffSwitchDefaultsOff(t *testing.T) {
	for _, v := range []string{"", "off", "0", "false", "no", "garbage"} {
		if claimAuditOffOn(v) {
			t.Fatalf("%q must leave the claim audit running", v)
		}
	}
	for _, v := range []string{"on", "1", "true", "YES", " on "} {
		if !claimAuditOffOn(v) {
			t.Fatalf("%q must turn the switch on", v)
		}
	}
}

func TestClaimAuditKilledOnlyClaimAudit(t *testing.T) {
	if claimAuditKilled(false, "claim_audit", "claim_audit") {
		t.Fatal("switch off: the call goes upstream as before")
	}
	if !claimAuditKilled(true, "claim_audit", "") || !claimAuditKilled(true, "chatgpt", "claim_audit") {
		t.Fatal("switch on: claim_audit is answered by the server")
	}
	for _, ct := range []string{"chatgpt", "grounding_fix", "highlights", "barnum_judge"} {
		if claimAuditKilled(true, ct, ct) {
			t.Fatalf("%s must never be answered by the switch", ct)
		}
	}
}

func TestClaimAuditOffReplyIsAnEmptyClaimList(t *testing.T) {
	var v struct {
		Claims []interface{} `json:"claims"`
	}
	if err := json.Unmarshal([]byte(claimAuditOffReply), &v); err != nil || v.Claims == nil || len(v.Claims) != 0 {
		t.Fatalf("the app must read an empty list: %v %v", err, v.Claims)
	}
	// _callChatGPTProxy treats a short reply with refusal words as a refusal
	low := strings.ToLower(claimAuditOffReply)
	for _, w := range []string{"sorry", "unable", "can't", "cannot", "извините", "не могу"} {
		if strings.Contains(low, w) {
			t.Fatalf("reply reads as a refusal: %q", w)
		}
	}
}

func TestModelWatchOffLine(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	if line, err := modelWatchOffLine(analyticsDB, 24); err != nil || line != "" {
		t.Fatalf("no switched-off calls → no line, got %q %v", line, err)
	}
	for i := 0; i < 3; i++ {
		analyticsDB.Exec(`INSERT INTO model_watch_events (tag, client_model, upstream_model, status, json_ok, items)
			VALUES (?, 'gpt-4o-mini', 'off', 'off', -1, 0)`, claimAuditOffTag)
	}
	line, err := modelWatchOffLine(analyticsDB, 24)
	if err != nil || !strings.Contains(line, "выключатель CLAIM_AUDIT_OFF: 3 вызовов claim_audit отданы пустым списком") {
		t.Fatalf("line=%q err=%v", line, err)
	}
	text, _, err := modelWatchReport(analyticsDB, 24)
	if err != nil || !strings.Contains(text, "выключатель CLAIM_AUDIT_OFF: 3") {
		t.Fatalf("report must show the switch:\n%s", text)
	}
	if strings.Contains(text, "claim_audit [gpt-4o-mini → off]") {
		t.Fatalf("switched-off rows must not enter the model comparison:\n%s", text)
	}
}

func TestRecordClaimAuditOff(t *testing.T) {
	setupModelWatchDB(t)
	recordClaimAuditOff("gpt-4o-mini")
	waitRows(t, 1)
	var tag, status string
	analyticsDB.QueryRow(`SELECT tag, status FROM model_watch_events`).Scan(&tag, &status)
	if tag != claimAuditOffTag || status != "off" {
		t.Fatalf("row %s/%s", tag, status)
	}
}
