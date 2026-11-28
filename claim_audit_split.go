package main

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
)

// A270 (28.11.2026): the app's validator turns every extracted claim into
// ONE fact by its type (guru_response_validator.dart syntheticEnglishClaims,
// :2826–2856): type=position renders the sign only, type=house the house
// only — a sign inside a house claim (gpt-6-luna: 45 of 46 claims in one
// reply) or a house inside a position claim (4o-mini) is never checked. So in
// the claim_audit reply the server adds the missing twin:
//
//	house with a valid sign  → + position (planet, sign, quote, frame, year, current)
//	position with a house    → + house    (planet, house, quote, frame, year, current)
//
// The original claims stay byte for byte; an identical twin already present
// (type, planet, sign/house, frame, quote) is not added again. The quote is
// copied unchanged — the app's guard against invented signs
// (_sentenceNamesSign by quote, :2834) keeps working. Fail-open: any reply
// that does not parse, has no claims or needs nothing goes out as it came.
// Any model (coordinator 28.11 19:43).
//
//	CLAIM_AUDIT_SPLIT  on by default; "off" / "0" / "false" / "no" turns it off.
var claimAuditSplit = claimAuditFrameOn(os.Getenv("CLAIM_AUDIT_SPLIT"))

var claimAuditSigns = map[string]bool{"Aries": true, "Taurus": true, "Gemini": true, "Cancer": true, "Leo": true,
	"Virgo": true, "Libra": true, "Scorpio": true, "Sagittarius": true, "Capricorn": true, "Aquarius": true, "Pisces": true}

func claimHouse(v interface{}) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) || f < 1 || f > 12 {
		return 0, false
	}
	return int(f), true
}

func claimKey(typ string, c map[string]interface{}, slot string) string {
	q, _ := c["quote"].(string)
	p, _ := c["planet"].(string)
	fr, _ := c["frame"].(string)
	return typ + "\x00" + p + "\x00" + slot + "\x00" + fr + "\x00" + q
}

// splitClaimAuditReply returns the reply to send and how many claims it
// added; added == 0 means the reply is returned exactly as given.
func splitClaimAuditReply(reply string) (string, int) {
	start, end := strings.Index(reply, "{"), strings.LastIndex(reply, "}")
	if start < 0 || end <= start {
		return reply, 0
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(reply[start:end+1]), &top); err != nil {
		return reply, 0
	}
	var claims []json.RawMessage
	if err := json.Unmarshal(top["claims"], &claims); err != nil || len(claims) == 0 {
		return reply, 0
	}
	parsed := make([]map[string]interface{}, 0, len(claims))
	have := map[string]bool{}
	for _, raw := range claims {
		var c map[string]interface{}
		if json.Unmarshal(raw, &c) != nil {
			parsed = append(parsed, nil)
			continue
		}
		parsed = append(parsed, c)
		typ, _ := c["type"].(string)
		switch typ {
		case "position":
			if s, ok := c["sign"].(string); ok {
				have[claimKey("position", c, s)] = true
			}
		case "house":
			if h, ok := claimHouse(c["house"]); ok {
				have[claimKey("house", c, strconv.Itoa(h))] = true
			}
		}
	}
	var extra []json.RawMessage
	for _, c := range parsed {
		if c == nil {
			continue
		}
		planet, _ := c["planet"].(string)
		if planet == "" {
			continue
		}
		twin := func(typ string) map[string]interface{} {
			t := map[string]interface{}{"type": typ, "planet": planet}
			for _, k := range []string{"quote", "frame", "year", "current"} {
				if v, ok := c[k]; ok {
					t[k] = v
				}
			}
			return t
		}
		typ, _ := c["type"].(string)
		switch typ {
		case "house":
			s, ok := c["sign"].(string)
			if !ok || !claimAuditSigns[s] || have[claimKey("position", c, s)] {
				continue
			}
			t := twin("position")
			t["sign"] = s
			if b, err := json.Marshal(t); err == nil {
				extra = append(extra, b)
				have[claimKey("position", c, s)] = true
			}
		case "position":
			h, ok := claimHouse(c["house"])
			if !ok || have[claimKey("house", c, strconv.Itoa(h))] {
				continue
			}
			t := twin("house")
			t["house"] = h
			if b, err := json.Marshal(t); err == nil {
				extra = append(extra, b)
				have[claimKey("house", c, strconv.Itoa(h))] = true
			}
		}
	}
	if len(extra) == 0 {
		return reply, 0
	}
	all, err := json.Marshal(append(claims, extra...))
	if err != nil {
		return reply, 0
	}
	top["claims"] = all
	body, err := json.Marshal(top)
	if err != nil {
		return reply, 0
	}
	return reply[:start] + string(body) + reply[end+1:], len(extra)
}

func claimAuditClaims(reply string) []map[string]interface{} {
	start, end := strings.Index(reply, "{"), strings.LastIndex(reply, "}")
	if start < 0 || end <= start {
		return nil
	}
	var top struct {
		Claims []map[string]interface{} `json:"claims"`
	}
	if json.Unmarshal([]byte(reply[start:end+1]), &top) != nil {
		return nil
	}
	return top.Claims
}

// claimAuditSignCoverage: the model's own claims that carry a sign
// (counted in `model`, the reply as the model gave it), and how many of those
// signs the app will NOT check in `final` (the reply the app receives) — no
// position claim there names that planet in that sign. The server's twins are
// not counted as claims, so the total does not grow with the split.
func claimAuditSignCoverage(model, final string) (total, unchecked int) {
	// a sign counts as checked when some position claim carries it for the
	// same planet (the twin added by splitClaimAuditReply, or the model's own)
	checked := map[string]bool{}
	for _, c := range claimAuditClaims(final) {
		if t, _ := c["type"].(string); t == "position" {
			p, _ := c["planet"].(string)
			s, _ := c["sign"].(string)
			checked[p+"\x00"+s] = true
		}
	}
	for _, c := range claimAuditClaims(model) {
		s, ok := c["sign"].(string)
		if !ok || !claimAuditSigns[s] {
			continue
		}
		total++
		p, _ := c["planet"].(string)
		if !checked[p+"\x00"+s] {
			unchecked++
		}
	}
	return total, unchecked
}
