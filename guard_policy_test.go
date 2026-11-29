package main

import (
	"encoding/json"
	"reflect"
	"testing"
)

func envOf(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestGuardPolicyFromEnvUnsetSendsNothing(t *testing.T) {
	if p := guardPolicyFromEnv(envOf(nil)); p != nil {
		t.Fatalf("unset env must give no policy, got %+v", p)
	}
	// byte for byte as before: no "guard" key at all
	b, _ := json.Marshal(ChatGPTProxyResponse{Success: true, Content: "x", Guard: guardPolicyFromEnv(envOf(nil))})
	if string(b) != `{"success":true,"content":"x"}` {
		t.Fatalf("reply changed: %s", b)
	}
}

func TestGuardPolicyFromEnvRules(t *testing.T) {
	p := guardPolicyFromEnv(envOf(map[string]string{"GUARD_OBSERVE": " *:* , zh ", "GUARD_ENFORCE": "ru:dasha,BAD RULE,en:*"}))
	if p == nil || !reflect.DeepEqual(p.Observe, []string{"*:*", "zh"}) || !reflect.DeepEqual(p.Enforce, []string{"ru:dasha", "en:*"}) {
		t.Fatalf("got %+v", p)
	}
	b, _ := json.Marshal(ChatGPTProxyResponse{Success: true, Content: "x", Guard: p})
	if string(b) != `{"success":true,"content":"x","guard":{"observe":["*:*","zh"],"enforce":["ru:dasha","en:*"]}}` {
		t.Fatalf("wire: %s", b)
	}
}

func TestGuardPolicyEmptyEnvTurnsObservingOff(t *testing.T) {
	p := guardPolicyFromEnv(envOf(map[string]string{"GUARD_OBSERVE": ""}))
	b, _ := json.Marshal(p)
	if p == nil || string(b) != `{"observe":[],"enforce":[]}` {
		t.Fatalf("set-but-empty must send empty lists, got %s", b)
	}
}
