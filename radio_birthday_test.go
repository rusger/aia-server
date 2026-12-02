package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// radioWithBirthdaySlugs adds birthday_f / birthday_m to the catalog (en + ru; _m without ru when noMaleRu).
func radioWithBirthdaySlugs(noMaleRu bool) func(in *radioInputs) {
	return func(in *radioInputs) {
		slugs := map[string]map[string]radioCatEntry{}
		keys := map[string]bool{}
		for s, l := range in.cat.slugs {
			slugs[s] = l
		}
		for k := range in.cat.keys {
			keys[k] = true
		}
		add := func(slug, lang, key string, dur float64) {
			if slugs[slug] == nil {
				slugs[slug] = map[string]radioCatEntry{}
			}
			slugs[slug][lang] = radioCatEntry{Key: key, Dur: dur}
			keys[key] = true
		}
		add(radioBirthdayF, "en", strings.Repeat("a", 40), 9.5)
		add(radioBirthdayF, "ru", strings.Repeat("b", 40), 14.2)
		add(radioBirthdayM, "en", strings.Repeat("c", 40), 9.8)
		if !noMaleRu {
			add(radioBirthdayM, "ru", strings.Repeat("d", 40), 14.6)
		}
		in.cat = &radioCat{slugs: slugs, keys: keys}
	}
}

func radioBirthdayOn(mods ...func(in *radioInputs)) func(in *radioInputs) {
	return func(in *radioInputs) {
		for _, m := range mods {
			m(in)
		}
		in.birthday = true
	}
}

func TestRadioBirthdayGreetingBeforeEveryBlock(t *testing.T) {
	dir := radioTestDir(t, "2026-10-13")
	at := radioDay("2026-10-13")
	plain := radioBuildWith(t, dir, fixtureFacts(t), at, "ru", nil, nil, radioWithBirthdaySlugs(false))
	pl := radioBuildWith(t, dir, fixtureFacts(t), at, "ru", nil, nil, radioBirthdayOn(radioWithBirthdaySlugs(false)))

	// Not the birthday: no greeting at all.
	for _, it := range plain.Items {
		if it.Kind == "birthday" {
			t.Fatalf("greeting on a plain day: %+v", it)
		}
	}
	// Birthday: the same items in the same order; the playlist opens with a greeting, every greeting is followed by
	// its group's first line (same block), and there is one per group: more than the rubrics, fewer than the lines.
	var rest []radioItem
	greets := 0
	rubrics := map[string]bool{}
	for i, it := range pl.Items {
		if it.Kind != "birthday" {
			rest = append(rest, it)
			rubrics[it.Rubric] = true
			continue
		}
		greets++
		if i+1 >= len(pl.Items) || pl.Items[i+1].Kind == "birthday" || pl.Items[i+1].Block != it.Block {
			t.Fatalf("greeting at %d is not followed by its block: %+v", i, it)
		}
		next := pl.Items[i+1]
		wantM := strings.HasPrefix(next.voice, "am_")
		if (it.Cat == radioBirthdayM) != wantM {
			t.Errorf("greeting %s before a %q line", it.Cat, next.voice)
		}
		if it.Srcs["ru"] == "" || it.Durs["ru"] == 0 || !strings.HasPrefix(it.Src, "/api/radio/cat/") {
			t.Errorf("greeting without the listener's language: %+v", it)
		}
		if got := next.Start - (it.Start + it.span); got < radioNoteGap-0.11 || got > radioNoteGap+0.11 {
			t.Errorf("gap after the greeting = %.1f, want %.1f", got, radioNoteGap)
		}
	}
	if pl.Items[0].Kind != "birthday" {
		t.Errorf("the playlist opens with %s, not the greeting", pl.Items[0].Kind)
	}
	if last := pl.Items[len(pl.Items)-2]; last.Kind != "birthday" || last.Rubric != rubClosing {
		t.Errorf("the closing is not greeted: %+v", last)
	}
	if greets <= len(rubrics) || greets >= len(rest) {
		t.Errorf("greetings = %d (rubrics %d, lines %d): not one per group", greets, len(rubrics), len(rest))
	}
	if len(rest) != len(plain.Items) {
		t.Fatalf("items without greetings = %d, plain = %d", len(rest), len(plain.Items))
	}
	for i := range rest {
		if rest[i].ID != plain.Items[i].ID || rest[i].Block != plain.Items[i].Block {
			t.Fatalf("item %d differs: %s/%s vs %s/%s", i, rest[i].ID, rest[i].Block, plain.Items[i].ID, plain.Items[i].Block)
		}
	}
	// Both voices are used (the fixture has af_heart and am_michael leads).
	seen := map[string]bool{}
	for _, it := range pl.Items {
		if it.Kind == "birthday" {
			seen[it.Cat] = true
		}
	}
	if !seen[radioBirthdayF] || !seen[radioBirthdayM] {
		t.Errorf("voices used: %v, want both", seen)
	}
	// The JSON the app parses: kind birthday with srcs.
	b, _ := json.Marshal(pl)
	if !strings.Contains(string(b), `"kind":"birthday"`) {
		t.Error("no kind birthday in the JSON")
	}
}

func TestRadioBirthdayFallbacks(t *testing.T) {
	dir := radioTestDir(t, "2026-10-13")
	at := radioDay("2026-10-13")
	// birthday_m has no ru: catItem falls back to en for src but keeps the greeting; still a greeting before each block.
	pl := radioBuildWith(t, dir, fixtureFacts(t), at, "ru", nil, nil, radioBirthdayOn(radioWithBirthdaySlugs(true)))
	n := 0
	for _, it := range pl.Items {
		if it.Kind == "birthday" {
			n++
		}
	}
	if n == 0 {
		t.Fatal("no greeting when one voice lacks the language")
	}
	// No birthday slugs in the catalog: the playlist is the plain one.
	plain := radioBuild(t, dir, fixtureFacts(t), at, "ru", nil, nil)
	none := radioBuildWith(t, dir, fixtureFacts(t), at, "ru", nil, nil, func(in *radioInputs) { in.birthday = true })
	a, _ := json.Marshal(plain)
	b, _ := json.Marshal(none)
	if string(a) != string(b) {
		t.Error("birthday without catalog slugs changed the playlist")
	}
}

func TestRadioIsBirthday(t *testing.T) {
	d := func(s string) time.Time {
		v, err := time.Parse("2006-01-02", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	b := d("1990-12-02")
	leap := d("1992-02-29")
	cases := []struct {
		birth *time.Time
		today string
		want  bool
	}{
		{&b, "2026-12-02", true},
		{&b, "2026-12-01", false},
		{&b, "2026-11-02", false},
		{nil, "2026-12-02", false},
		{&leap, "2027-02-28", true}, // common year: 28 Feb
		{&leap, "2027-03-01", false},
		{&leap, "2028-02-29", true}, // leap year: the day itself
		{&leap, "2028-02-28", false},
	}
	for _, c := range cases {
		if got := radioIsBirthday(c.birth, d(c.today)); got != c.want {
			t.Errorf("birth %v today %s = %v, want %v", c.birth, c.today, got, c.want)
		}
	}
}

func TestRadioListenerToday(t *testing.T) {
	now := time.Date(2026, 12, 1, 23, 30, 0, 0, time.UTC)
	day := func(x time.Time) string { return x.Format("2006-01-02") }
	if got := day(radioListenerToday(now, "", "2")); got != "2026-12-02" {
		t.Errorf("UTC+2 at 23:30 UTC = %s, want 2026-12-02", got)
	}
	if got := day(radioListenerToday(now, "", "-5.5")); got != "2026-12-01" {
		t.Errorf("UTC-5.5 = %s", got)
	}
	if got := day(radioListenerToday(now, "", "")); got != "2026-12-01" {
		t.Errorf("no zone = %s", got)
	}
	if got := day(radioListenerToday(now, "", "99")); got != "2026-12-01" {
		t.Errorf("bad zone = %s", got)
	}
	if got := day(radioListenerToday(now, "2026-12-05", "2")); got != "2026-12-05" {
		t.Errorf("at wins = %s", got)
	}
}

func TestRadioBirthdayEvery(t *testing.T) {
	for v, want := range map[string]float64{"": 0, "block": 0, "junk": 0, "-5": 0, "0": 0, "first": -1, " FIRST ": -1, "20": 1200} {
		if got := radioBirthdayEvery(v); got != want {
			t.Errorf("radioBirthdayEvery(%q) = %v, want %v", v, got, want)
		}
	}
	dir := radioTestDir(t, "2026-10-13")
	at := radioDay("2026-10-13")
	build := func(every string) []radioItem {
		t.Setenv("RADIO_BIRTHDAY_EVERY", every)
		return radioBuildWith(t, dir, fixtureFacts(t), at, "ru", nil, nil, radioBirthdayOn(radioWithBirthdaySlugs(false))).Items
	}
	greets := func(items []radioItem) (idx []int) {
		for i, it := range items {
			if it.Kind == "birthday" {
				idx = append(idx, i)
			}
		}
		return idx
	}
	each := build("")
	eachJ, _ := json.Marshal(each)
	junkJ, _ := json.Marshal(build("junk"))
	if string(eachJ) != string(junkJ) {
		t.Fatal("an unparsable value must keep the every-block playlist")
	}
	all := greets(each)
	if len(all) < 3 || all[0] != 0 {
		t.Fatalf("every block: want ≥3 greetings opening the playlist, got %v", all)
	}

	first := build("first")
	if g := greets(first); len(g) != 1 || g[0] != 0 {
		t.Fatalf("first: want one greeting at 0, got %v", g)
	}

	const n = 10
	ten := build("10")
	g := greets(ten)
	if g[0] != 0 || len(g) >= len(all) || len(g) < 2 {
		t.Fatalf("10 min: want 2..%d greetings starting at 0, got %v", len(all)-1, g)
	}
	for k := 1; k < len(g); k++ {
		if gap := ten[g[k]].Start - ten[g[k-1]].Start; gap < n*60 {
			t.Errorf("greetings %d and %d only %.0f s apart (< %d min)", g[k-1], g[k], gap, n)
		}
	}
	// The other items are the plain playlist in both modes.
	strip := func(items []radioItem) (ids []string) {
		for _, it := range items {
			if it.Kind != "birthday" {
				ids = append(ids, it.ID)
			}
		}
		return ids
	}
	if a, b := strings.Join(strip(each), ","), strings.Join(strip(ten), ","); a != b {
		t.Error("the frequency must not change the non-greeting items")
	}
}
