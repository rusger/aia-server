package main

import (
	"log"
	"os"
	"regexp"
	"strings"
)

// A270 (owner 29.11.2026 00:52/00:58): the app's fact guard can run in
// OBSERVE mode per language and violation kind — findings are recorded, the
// answer is not rewritten or cut (my_first_app lib/services/guard_policy.dart,
// merge 206621b95). The proxy hands the policy to the app on every successful
// chat reply as
//
//	"guard": {"observe": ["*:*"], "enforce": ["ru:dasha"]}
//
// rule "lang:kind", "*" = any; a kind is observed when an observe rule
// matches and no enforce rule does.
//
//	GUARD_OBSERVE / GUARD_ENFORCE  comma-separated rules.
//
// Neither variable set → NO field: the reply is byte for byte as before and
// the app keeps its last policy (none = today's behaviour). Either set, even
// empty → the field is sent; both empty turns observing off in the app.
type guardPolicyWire struct {
	Observe []string `json:"observe"`
	Enforce []string `json:"enforce"`
}

var serverGuardPolicy = guardPolicyFromEnv(os.LookupEnv)

var guardRuleRe = regexp.MustCompile(`^(\*|[a-z]{2,3})(:(\*|[a-z_]+))?$`)

func parseGuardRules(name, raw string) []string {
	out := []string{}
	for _, r := range strings.Split(raw, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if !guardRuleRe.MatchString(r) {
			log.Printf("⚠️ %s: rule %q dropped (want lang:kind, * allowed)", name, r)
			continue
		}
		out = append(out, r)
	}
	return out
}

func guardPolicyFromEnv(lookup func(string) (string, bool)) *guardPolicyWire {
	obs, okObs := lookup("GUARD_OBSERVE")
	enf, okEnf := lookup("GUARD_ENFORCE")
	if !okObs && !okEnf {
		return nil
	}
	return &guardPolicyWire{
		Observe: parseGuardRules("GUARD_OBSERVE", obs),
		Enforce: parseGuardRules("GUARD_ENFORCE", enf),
	}
}
