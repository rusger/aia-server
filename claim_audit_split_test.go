package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func splitClaims(t *testing.T, reply string) []map[string]interface{} {
	t.Helper()
	var top struct {
		Claims []map[string]interface{} `json:"claims"`
	}
	if err := json.Unmarshal([]byte(reply[strings.Index(reply, "{"):strings.LastIndex(reply, "}")+1]), &top); err != nil {
		t.Fatalf("reply does not parse: %v\n%s", err, reply)
	}
	return top.Claims
}

func TestSplitHouseWithSignAddsPosition(t *testing.T) {
	in := `{"claims":[{"type":"house","quote":"火星位于天蝎座第三宫","planet":"Mars","sign":"Scorpio","house":3,"frame":"natal","year":2027}]}`
	out, added := splitClaimAuditReply(in)
	if added != 1 {
		t.Fatalf("added %d", added)
	}
	cl := splitClaims(t, out)
	if len(cl) != 2 || cl[0]["type"] != "house" || cl[1]["type"] != "position" || cl[1]["sign"] != "Scorpio" ||
		cl[1]["planet"] != "Mars" || cl[1]["quote"] != "火星位于天蝎座第三宫" || cl[1]["frame"] != "natal" || cl[1]["year"] != 2027.0 {
		t.Fatalf("%v", cl)
	}
	if _, has := cl[1]["house"]; has {
		t.Fatalf("position twin carries a house: %v", cl[1])
	}
	// the original claim is kept byte for byte
	if !strings.Contains(out, `{"type":"house","quote":"火星位于天蝎座第三宫","planet":"Mars","sign":"Scorpio","house":3,"frame":"natal","year":2027}`) {
		t.Fatalf("original changed: %s", out)
	}
}

func TestSplitPositionWithHouseAddsHouse(t *testing.T) {
	in := `{"claims":[{"type":"position","quote":"Sun in Libra in the 10th","planet":"Sun","sign":"Libra","house":10,"frame":"natal","current":true}]}`
	out, added := splitClaimAuditReply(in)
	cl := splitClaims(t, out)
	if added != 1 || len(cl) != 2 || cl[1]["type"] != "house" || cl[1]["house"] != 10.0 || cl[1]["current"] != true {
		t.Fatalf("added=%d %v", added, cl)
	}
	if _, has := cl[1]["sign"]; has {
		t.Fatalf("house twin carries a sign: %v", cl[1])
	}
}

func TestSplitNoDuplicates(t *testing.T) {
	// the twin is already there; and the same house claim repeated twice
	in := `{"claims":[{"type":"house","quote":"q one","planet":"Mars","sign":"Scorpio","house":3,"frame":"natal"},` +
		`{"type":"position","quote":"q one","planet":"Mars","sign":"Scorpio","frame":"natal"},` +
		`{"type":"house","quote":"q two","planet":"Rahu","sign":"Libra","house":2,"frame":"natal"},` +
		`{"type":"house","quote":"q two","planet":"Rahu","sign":"Libra","house":2,"frame":"natal"}]}`
	out, added := splitClaimAuditReply(in)
	if added != 1 || len(splitClaims(t, out)) != 5 {
		t.Fatalf("added=%d\n%s", added, out)
	}
}

func TestSplitFailOpenByteForByte(t *testing.T) {
	for _, in := range []string{
		"",
		"no json at all",
		`{"claims":[{"type":"position","quote":"cut`, // cut at the token limit
		`{"claims":[]}`,
		`{"claims":"oops"}`,
		`{"other":1}`,
		`{"claims":[{"type":"house","quote":"q","planet":"Mars","house":3}]}`,                    // no sign: nothing to add
		`{"claims":[{"type":"house","quote":"q","planet":"Mars","sign":"Ophiuchus","house":3}]}`, // not a sign
		`{"claims":[{"type":"position","quote":"q","planet":"Mars","sign":"Leo","house":13}]}`,   // not a house
		`{"claims":[{"type":"position","quote":"q","sign":"Leo","house":5}]}`,                    // no planet
		"```json\n{\"claims\":[{\"type\":\"nakshatra\",\"quote\":\"q\",\"planet\":\"Moon\",\"nakshatra\":\"Hasta\"}]}\n```",
	} {
		if out, added := splitClaimAuditReply(in); out != in || added != 0 {
			t.Errorf("changed %q → %q (added %d)", in, out, added)
		}
	}
}

func TestSplitKeepsTextAroundJSON(t *testing.T) {
	in := "```json\n{\"claims\":[{\"type\":\"house\",\"quote\":\"q\",\"planet\":\"Moon\",\"sign\":\"Gemini\",\"house\":9}]}\n```"
	out, added := splitClaimAuditReply(in)
	if added != 1 || !strings.HasPrefix(out, "```json\n{") || !strings.HasSuffix(out, "}\n```") {
		t.Fatalf("%q", out)
	}
}

func TestClaimAuditSignCoverage(t *testing.T) {
	in := `{"claims":[{"type":"house","quote":"a","planet":"Mars","sign":"Scorpio","house":3},` +
		`{"type":"position","quote":"b","planet":"Sun","sign":"Libra"},{"type":"house","quote":"c","planet":"Moon","house":9}]}`
	if tot, un := claimAuditSignCoverage(in, in); tot != 2 || un != 1 {
		t.Fatalf("before split %d/%d, want 2/1", tot, un)
	}
	out, _ := splitClaimAuditReply(in)
	if tot, un := claimAuditSignCoverage(in, out); tot != 2 || un != 0 {
		t.Fatalf("after split %d/%d, want 2/0 (twins are not the model's claims)", tot, un)
	}
}

func TestClaimAuditSplitSwitch(t *testing.T) {
	if claimAuditFrameOn("off") || !claimAuditFrameOn("") {
		t.Fatal("switch parsing")
	}
}
