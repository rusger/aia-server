package main

import (
	"strings"
	"testing"
)

// The D1 lines of a real Guru-chat prompt (Astrolog output, positions only).
const childSexFixtureD1 = `=== NATAL CHART (D1) ===
Body  Locat. Ret. Lati. Rul.      House  Rul. Veloc.    Whole Houses

Sun : 16Sco48   + 0:00' (-) [10th house] [-] +1.014  -  House cusp  1:  0Aqu00
Moon: 19Vir42   + 4:23' (-) [ 8th house] [f] +11.82  -  House cusp  2:  0Pis00
Merc:  1Sco18   + 1:15' (-) [10th house] [-] +1.488  -  House cusp  3:  0Ari00
Venu: 16Lib44   + 1:44' (o) [ 9th house] [-] +1.238  -  House cusp  4:  0Tau00
Mars: 14Sag17   - 1:05' (-) [11th house] [-] +0.765  -  House cusp  5:  0Gem00
Jupi: 12Vir39   + 1:11' (d) [ 8th house] [-] +0.144  -  House cusp  6:  0Can00
Satu: 14Vir16   + 2:13' (-) [ 8th house] [-] +0.077  -  House cusp  7:  0Leo00
Nort: 20Can29 R + 0:00' (-) [ 6th house] [-] -0.052
Asce: 12Aqu02   + 0:00'     [ 1st house]     +965.3  Wat  1   3   0   4   A:10

=== NAVAMSHA CHART (D9) ===
Sun : 16Sag48   + 0:00' (-) [12th house] [d] +1.014
Asce: 12Cap02   + 0:00'     [ 1st house]     +965.3
`

func TestChildSexNavamshaMatchesAstrolog(t *testing.T) {
	lon, ok := natalLongitudes(childSexFixtureD1)
	if !ok {
		t.Fatal("D1 lines not parsed")
	}
	if got := zodiacName[signOf(lon["Mercury"])]; got != "Scorpio" {
		t.Fatalf("Mercury sign %s (D1 block must win over D9)", got)
	}
	// Astrolog's own D9 block for this chart (fact_basis 14.11.2026)
	want := map[string]string{"Sun": "Sagittarius", "Moon": "Gemini", "Mercury": "Cancer", "Venus": "Pisces",
		"Mars": "Leo", "Jupiter": "Aries", "Saturn": "Taurus", "Ascendant": "Capricorn"}
	for p, w := range want {
		if got := zodiacName[navamshaSign(lon[p])]; got != w {
			t.Errorf("%s navamsha %s, Astrolog says %s", p, got, w)
		}
	}
}

func TestSaptamsha(t *testing.T) {
	// odd sign counts from itself, even from the 7th: 0°–4°17′ of Aries = Aries,
	// 0°–4°17′ of Taurus = Scorpio, the last part of Aries = Libra, of Taurus = Taurus;
	// 12°02′ Aquarius (odd) is its 3rd part, counted from Aquarius = Aries.
	for _, c := range []struct {
		lon  float64
		want string
	}{{1, "Aries"}, {31, "Scorpio"}, {29.9, "Libra"}, {59.9, "Taurus"}, {12 + 2.0/60 + 300, "Aries"}} {
		if got := zodiacName[saptamshaSign(c.lon)]; got != c.want {
			t.Errorf("D7 of %.2f = %s, want %s", c.lon, got, c.want)
		}
	}
}

func TestChildSexTableOwnerChart(t *testing.T) {
	table := childSexTable(childSexFixtureD1)
	for _, must := range []string{"| 1 | 5th house (children) sign | Gemini, odd sign | boy |",
		"5th lord Mercury — sign | Scorpio, even | girl", "5th lord Mercury — navamsha | Cancer, even | girl",
		"Jupiter (putra-karaka) — sign | Virgo, even | girl", "Jupiter (putra-karaka) — navamsha | Aries, odd | boy",
		"Aspect on the 5th: Mars | from Sagittarius, male planet | boy",
		"Aspect on the 5th: Jupiter | from Virgo", // Jupiter's 10th? no — must NOT be here, checked below
	} {
		if must == "Aspect on the 5th: Jupiter | from Virgo" {
			if strings.Contains(table, must) {
				t.Error("Jupiter in Virgo does not aspect Gemini (10th from it)")
			}
			continue
		}
		if !strings.Contains(table, must) {
			t.Errorf("table lost %q:\n%s", must, table)
		}
	}
	if !strings.Contains(table, "TOTAL: ") || !strings.Contains(table, " of ") || !strings.Contains(table, "do not recount") ||
		!strings.Contains(table, "child's mother") {
		t.Errorf("total/usage missing:\n%s", table)
	}
	t.Logf("\n%s", table)
}

func TestChildSexTableNoChart(t *testing.T) {
	if childSexTable("You are a Vedic Guru. No chart here.") != "" {
		t.Fatal("table without chart lines")
	}
	if childSexTable("NATAL CHART (D1):\nSun : 16Sco48\n") != "" {
		t.Fatal("table from an incomplete chart")
	}
}

func TestChildSexQuestion(t *testing.T) {
	for _, q := range []string{"My wife is pregnant. Will it be a boy or a girl?", "Будет мальчик или девочка?",
		"Какой пол ребёнка?", "¿Será niño o niña?", "Ce sera un garçon ou une fille ?", "Wird es ein Junge oder ein Mädchen?",
		"男孩还是女孩？", "男の子ですか、女の子ですか", "아들일까요 딸일까요?", "लड़का होगा या लड़की?", "Son or daughter?"} {
		if !childSexQuestion(q) {
			t.Errorf("missed %q", q)
		}
	}
	for _, q := range []string{"When will I marry?", "Когда я сменю работу?", "Tell me about my career"} {
		if childSexQuestion(q) {
			t.Errorf("false hit %q", q)
		}
	}
}

func TestGuruChatGetsTableOnlyForTheQuestion(t *testing.T) {
	sys := "You are a VEDIC GURU - a master astrologer\n" + childSexFixtureD1
	out := withGuruChatRules([]map[string]string{{"role": "system", "content": sys}, {"role": "user", "content": "boy or girl?"}})
	if len(out) != 4 || !strings.HasPrefix(out[2]["content"], "CHILD'S SEX") || out[3]["role"] != "user" {
		t.Fatalf("table not after the rule: %d messages", len(out))
	}
	out = withGuruChatRules([]map[string]string{{"role": "system", "content": sys}, {"role": "user", "content": "my career?"}})
	if len(out) != 3 {
		t.Fatalf("table added to an unrelated question")
	}
}

func TestVoiceInstructionsCarryTable(t *testing.T) {
	full := voiceInstructions(childSexFixtureD1)
	if !strings.HasPrefix(full, voiceHardRules) || !strings.HasSuffix(strings.TrimSpace(full), "fuller reading.") ||
		!strings.Contains(full, "TOTAL: 5 of 9") {
		t.Fatalf("call instructions without the table:\n%.300s", full[len(full)-300:])
	}
	if got := voiceInstructions("Асцендент Телец."); got != voiceHardRules+"Асцендент Телец." {
		t.Fatal("instructions without a chart changed")
	}
}
