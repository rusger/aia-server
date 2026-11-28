package main

import (
	"strings"
	"testing"
)

func frameReq() map[string]interface{} {
	return map[string]interface{}{
		"model": "gpt-4o-mini",
		"messages": []map[string]string{
			{"role": "system", "content": "Extract every astrological FACTUAL claim. If none, return {\"claims\":[]}."},
			{"role": "user", "content": "太阳位于天秤座，在本命盘第十宫。"},
		},
		"temperature": 0.0,
		"max_tokens":  900,
	}
}

func lunaRemap() modelRemapConfig {
	return loadModelRemap("gpt-4o-mini=gpt-6-luna,gpt-4.1-mini=gpt-6-luna", "none", "")
}

func TestClaimAuditFrameAppliedOnRemap(t *testing.T) {
	req := frameReq()
	orig := req["messages"].([]map[string]string)
	if up := applyModelRemap(lunaRemap(), req, "gpt-4o-mini", "claim_audit", "claim_audit"); up != "gpt-6-luna" {
		t.Fatalf("upstream %s", up)
	}
	msgs := req["messages"].([]map[string]string)
	if !strings.HasSuffix(msgs[0]["content"], claimAuditFrameNote) {
		t.Fatalf("system: %q", msgs[0]["content"])
	}
	if msgs[1]["content"] != "<reading>\n太阳位于天秤座，在本命盘第十宫。\n</reading>" {
		t.Fatalf("user: %q", msgs[1]["content"])
	}
	if !claimAuditFramed(req) {
		t.Fatal("framed not detected")
	}
	// the caller's slice (kept by the watchdog and the logs) is untouched
	if strings.Contains(orig[1]["content"], "<reading>") || strings.Contains(orig[0]["content"], "<reading>") {
		t.Fatalf("original mutated: %v", orig)
	}
}

func TestClaimAuditFrameIdempotent(t *testing.T) {
	req := frameReq()
	frameClaimAudit(req)
	frameClaimAudit(req)
	msgs := req["messages"].([]map[string]string)
	if strings.Count(msgs[0]["content"], "between <reading> and </reading>") != 1 ||
		strings.Count(msgs[1]["content"], "<reading>") != 1 {
		t.Fatalf("framed twice: %v", msgs)
	}
}

func TestClaimAuditFrameOnlyClaimAuditAndOnlyWhenRemapped(t *testing.T) {
	for _, ct := range []string{"chatgpt", "highlights", "marathon_report", "grounding_fix"} {
		req := frameReq()
		applyModelRemap(lunaRemap(), req, "gpt-4o-mini", ct, ct)
		msgs := req["messages"].([]map[string]string)
		if strings.Contains(msgs[1]["content"], "<reading>") || strings.Contains(msgs[0]["content"], "<reading>") {
			t.Fatalf("%s got the frame: %v", ct, msgs)
		}
	}
	// claim_audit skipped by the remap (temporary revert) → untouched
	req := frameReq()
	skip := loadModelRemap("gpt-4o-mini=gpt-6-luna", "claim_audit", "")
	if up := applyModelRemap(skip, req, "gpt-4o-mini", "claim_audit", "claim_audit"); up != "gpt-4o-mini" || claimAuditFramed(req) {
		t.Fatalf("skipped claim_audit was framed (upstream %s)", up)
	}
	// a model that is not remapped → untouched
	req = frameReq()
	req["model"] = "gpt-5"
	if applyModelRemap(lunaRemap(), req, "gpt-5", "claim_audit", "claim_audit"); claimAuditFramed(req) {
		t.Fatal("not remapped but framed")
	}
}

func TestClaimAuditFrameSwitch(t *testing.T) {
	for v, want := range map[string]bool{"": true, "on": true, "1": true, "off": false, "0": false, "FALSE": false, " no ": false} {
		if got := claimAuditFrameOn(v); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
	old := claimAuditFrame
	claimAuditFrame = false
	defer func() { claimAuditFrame = old }()
	req := frameReq()
	applyModelRemap(lunaRemap(), req, "gpt-4o-mini", "claim_audit", "claim_audit")
	if claimAuditFramed(req) {
		t.Fatal("switched off but framed")
	}
}

func TestClaimAuditFrameWithoutSystemMessage(t *testing.T) {
	req := map[string]interface{}{"messages": []map[string]string{{"role": "user", "content": "text"}}}
	frameClaimAudit(req)
	frameClaimAudit(req) // idempotent on this branch too
	msgs := req["messages"].([]map[string]string)
	if strings.Count(msgs[0]["content"], claimAuditFrameMarker) != 1 || len(msgs) != 2 || msgs[0]["role"] != "system" || msgs[1]["content"] != "<reading>\ntext\n</reading>" {
		t.Fatalf("%v", msgs)
	}
}
