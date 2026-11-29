package main

import (
	"strings"
	"testing"
)

func TestWithGuruChatRules(t *testing.T) {
	for _, head := range []string{"You are a VEDIC GURU - a master astrologer", "You are a Vedic Guru - a master astrologer", "  you are a vedic guru"} {
		in := []map[string]string{{"role": "system", "content": head + "…"}, {"role": "user", "content": "boy or girl?"}}
		out := withGuruChatRules(in)
		if len(out) != 3 || out[1]["role"] != "system" || out[1]["content"] != guruChatNoRefusalRule || out[2]["content"] != "boy or girl?" {
			t.Fatalf("%q: rule not placed right after the app prompt: %v", head, out)
		}
		if len(in) != 2 {
			t.Fatal("input modified")
		}
	}
	// several leading system messages: the rule goes after all of them
	in := []map[string]string{{"role": "system", "content": "You are a VEDIC GURU"}, {"role": "system", "content": "extra"},
		{"role": "user", "content": "q"}, {"role": "assistant", "content": "a"}}
	out := withGuruChatRules(in)
	if len(out) != 5 || out[2]["content"] != guruChatNoRefusalRule || out[3]["content"] != "q" {
		t.Fatalf("rule not after the system block: %v", out)
	}
	// other features pass through unchanged
	for _, other := range [][]map[string]string{
		nil,
		{{"role": "system", "content": "You are an astro-psychologist"}, {"role": "user", "content": "q"}},
		{{"role": "user", "content": "You are a Vedic Guru"}},
	} {
		if got := withGuruChatRules(other); len(got) != len(other) {
			t.Fatalf("non-Guru request changed: %v", got)
		}
	}
	for _, must := range []string{"never a refusal", "child's sex", "probability in words", "IS the strict grounding",
		"trust the doctors", "LONGEVITY rule", "never advise stopping a prescribed treatment", "get urgent help, then give the reading"} {
		if !strings.Contains(guruChatNoRefusalRule, must) {
			t.Errorf("rule lost %q", must)
		}
	}
}
