package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func setupModelWatchDB(t *testing.T) {
	t.Helper()
	setupAnswerIDTestDB(t) // :memory:, one connection, api_calls present
	if _, err := analyticsDB.Exec(`ALTER TABLE api_calls ADD COLUMN client_tag TEXT DEFAULT ''`); err != nil {
		t.Fatal(err)
	}
	modelWatchTableOnce, modelWatchTableErr = syncOnceReset(), nil
	modelWatchPrunedAt = time.Time{}
	old := modelWatchDir
	modelWatchDir = t.TempDir()
	t.Cleanup(func() { modelWatchDir = old; modelWatchTableOnce, modelWatchTableErr = syncOnceReset(), nil })
}

func waitRows(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var c int
		if err := analyticsDB.QueryRow(`SELECT count(*) FROM model_watch_events`).Scan(&c); err == nil && c >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected %d watch rows", n)
}

func TestModelWatchSkipsNewModels(t *testing.T) {
	if w := modelWatchStart("gpt-6-luna", "gpt-6-luna", "chatgpt", "", nil); w != nil {
		t.Fatal("a call that asked for gpt-6-luna must not be watched")
	}
	var w *modelWatchCall
	w.done("ok", "x", 1, 1, 0) // nil-safe
}

func TestModelWatchParse(t *testing.T) {
	cases := []struct {
		tag, content string
		ok, items    int
	}{
		{"claim_audit", `{"claims":[{"a":1},{"b":2}]}`, 1, 2},
		{"claim_audit", "```json\n{\"claims\":[]}\n```", 1, 0},
		{"claim_audit", `no json here`, 0, 0},
		{"claim_audit", `{"other":1}`, 0, 0},
		{"highlights", `{"1":["a","b"],"2":["c"],"3":[]}`, 1, 3},
		{"highlights", `{"x":["a"],"y":["b"],"z":["c"]}`, 1, 3},
		{"highlights", `{"a":["1"],"b":["2"],"c":["3"],"d":["4","5"]}`, 1, 3},
		{"highlights", `{"1":"oops"}`, 0, 0},
		{"chatgpt", `free text`, -1, 0},
	}
	for _, c := range cases {
		ok, n := modelWatchParse(c.tag, c.content)
		if ok != c.ok || n != c.items {
			t.Errorf("%s %q → %d/%d, want %d/%d", c.tag, c.content, ok, n, c.ok, c.items)
		}
	}
}

func TestModelWatchRowsAndAtMostThreeSamples(t *testing.T) {
	setupModelWatchDB(t)
	msgs := []map[string]string{{"role": "system", "content": "sys"}, {"role": "user", "content": "the input"}}
	for i := 0; i < 5; i++ {
		modelWatchStart("gpt-4o-mini", "gpt-6-luna", "claim_audit", "claim_audit", msgs).
			done("ok", `{"claims":[1,2,3]}`, 100, 50, 0)
	}
	modelWatchStart("gpt-4o-mini", "gpt-6-luna", "claim_audit", "claim_audit", msgs).done("http_500", "", 0, 0, 0)
	modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "chatgpt", "highlights", msgs).done("ok", "  ", 10, 0, 0)
	waitRows(t, 7)
	var empty, fail, items int
	analyticsDB.QueryRow(`SELECT count(*) FROM model_watch_events WHERE status='empty'`).Scan(&empty)
	analyticsDB.QueryRow(`SELECT count(*) FROM model_watch_events WHERE status='http_500'`).Scan(&fail)
	analyticsDB.QueryRow(`SELECT sum(items) FROM model_watch_events WHERE tag='claim_audit'`).Scan(&items)
	if empty != 1 || fail != 1 || items != 15 {
		t.Fatalf("empty=%d fail=%d items=%d", empty, fail, items)
	}
	time.Sleep(200 * time.Millisecond) // samples are written after the insert
	files, _ := filepath.Glob(filepath.Join(modelWatchDir, "claim_audit__gpt-6-luna__*.json"))
	if len(files) != modelWatchSamples {
		t.Fatalf("samples = %d, want %d", len(files), modelWatchSamples)
	}
	b, _ := os.ReadFile(files[0])
	if !strings.Contains(string(b), `"input": "the input"`) || !strings.Contains(string(b), `"client_model": "gpt-4o-mini"`) {
		t.Fatalf("sample: %s", b)
	}
}

func TestModelWatchAlarms(t *testing.T) {
	base := modelWatchStats{calls: 100, fails: 1, empty: 0, jsonChecked: 100, jsonBad: 1, items: 310, itemsN: 99,
		cost: 100 * 0.00068, prompt: 216300, completion: 59900}
	quiet := base
	quiet.cost = 100 * 0.00057
	if a := modelWatchAlarms(base, quiet); len(a) != 0 {
		t.Fatalf("normal day raised %v", a)
	}
	check := func(name string, mut func(*modelWatchStats), want string) {
		a := quiet
		mut(&a)
		got := strings.Join(modelWatchAlarms(base, a), "; ")
		if !strings.Contains(got, want) {
			t.Errorf("%s: alarms %q, want %q", name, got, want)
		}
	}
	check("errors", func(s *modelWatchStats) { s.fails = 5 }, "ошибки API")
	check("empty", func(s *modelWatchStats) { s.empty = 3 }, "пустые ответы")
	check("json", func(s *modelWatchStats) { s.jsonBad = 4 }, "неразобранный JSON")
	check("items down 22/31", func(s *modelWatchStats) { s.items = 99 * 2.0 }, "элементов на ответ")
	check("items up", func(s *modelWatchStats) { s.items = 99 * 5.0 }, "элементов на ответ")
	if a := modelWatchAlarms(base, func() modelWatchStats { s := quiet; s.cost = 100 * 0.0009; return s }()); len(a) != 0 {
		t.Fatalf("price per type is not an alarm any more (daily total is): %v", a)
	}
	few := quiet
	few.calls, few.fails = 3, 3
	if a := modelWatchAlarms(base, few); len(a) != 0 {
		t.Fatalf("under %d calls nothing is judged, got %v", modelWatchMinCalls, a)
	}
}

func TestModelWatchReportEndToEnd(t *testing.T) {
	setupModelWatchDB(t)
	if err := ensureModelWatchTable(); err != nil {
		t.Fatal(err)
	}
	ins := func(upstream, status string, items, n int) {
		for i := 0; i < n; i++ {
			analyticsDB.Exec(`INSERT INTO model_watch_events (tag, client_model, upstream_model, status, json_ok, items, prompt_tokens, completion_tokens)
				VALUES ('claim_audit','gpt-4o-mini',?,?,?,?,2163,599)`, upstream, status, map[bool]int{true: 1, false: -1}[status == "ok"], items)
		}
	}
	ins("gpt-4o-mini", "ok", 31, 10)
	ins("gpt-6-luna", "ok", 31, 10)
	text, alarm, err := modelWatchReport(analyticsDB, 24)
	if err != nil || alarm || !strings.Contains(text, "тревог нет") || !strings.Contains(text, "claim_audit [gpt-4o-mini → gpt-6-luna]") {
		t.Fatalf("quiet report alarm=%v err=%v:\n%s", alarm, err, text)
	}
	ins("gpt-6-luna", "ok", 5, 30) // claims per reply collapse
	text, alarm, _ = modelWatchReport(analyticsDB, 24)
	if !alarm || !strings.Contains(text, "ТРЕВОГА A270 claim_audit: элементов на ответ") {
		t.Fatalf("expected items alarm:\n%s", text)
	}
}

func TestModelWatchReportFallsBackToApiCalls(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	for i := 0; i < 10; i++ {
		analyticsDB.Exec(`INSERT INTO api_calls (device_id, call_type, model, prompt_tokens, completion_tokens, client_tag)
			VALUES ('d','chatgpt','gpt-4.1-mini',2330,352,'highlights')`)
		analyticsDB.Exec(`INSERT INTO model_watch_events (tag, client_model, upstream_model, status, json_ok, items, prompt_tokens, completion_tokens)
			VALUES ('highlights','gpt-4.1-mini','gpt-6-luna','ok',1,6,2330,352)`)
	}
	text, alarm, err := modelWatchReport(analyticsDB, 24)
	if err != nil || alarm || !strings.Contains(text, "до     вызовов 10") {
		t.Fatalf("alarm=%v err=%v:\n%s", alarm, err, text)
	}
}

var _ = sql.ErrNoRows

func syncOnceReset() sync.Once { return sync.Once{} }

func TestModelRemapSkipNoneRemapsEverything(t *testing.T) {
	cfg := loadModelRemap("gpt-4o-mini=gpt-6-luna,gpt-4.1-mini=gpt-6-luna", "none", "")
	for _, ct := range []string{"claim_audit", "barnum_judge", "highlights", "marathon_report"} {
		req := map[string]interface{}{"model": "gpt-4o-mini", "temperature": 0.2, "max_tokens": 900}
		if got := applyModelRemap(cfg, req, "gpt-4o-mini", ct, ct); got != "gpt-6-luna" || req["max_completion_tokens"] != 900 || req["temperature"] != nil {
			t.Fatalf("%s: model=%s req=%v", ct, got, req)
		}
	}
	if def := loadModelRemap("gpt-4o-mini=gpt-6-luna", "", ""); !def.skip["claim_audit"] {
		t.Fatal("empty SKIP must keep the default list")
	}
}

func TestDirectCallsUseReplacementModel(t *testing.T) {
	if radioCallLLM != "gpt-6-luna" {
		t.Fatalf("radioCallLLM = %s", radioCallLLM)
	}
	req := map[string]interface{}{}
	addReasoningEffort(req, "gpt-6-luna")
	if req["reasoning_effort"] != modelRemap.effort {
		t.Fatalf("effort: %v", req)
	}
	old := map[string]interface{}{}
	addReasoningEffort(old, "gpt-4.1")
	if _, has := old["reasoning_effort"]; has {
		t.Fatal("old family must not get reasoning_effort")
	}
}

func TestModelWatchScope(t *testing.T) {
	if modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "chatgpt", "", nil) != nil {
		t.Fatal("the main answer (switched 18.11) must not be watched")
	}
	for _, tag := range []string{"claim_audit", "highlights", "marathon_report"} {
		if modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "chatgpt", tag, nil) == nil {
			t.Fatalf("%s must be watched", tag)
		}
	}
	if modelWatchStart("gpt-4o-mini", "gpt-4o-mini", "claim_audit", "", nil) == nil {
		t.Fatal("untagged claim_audit (old builds) must be watched")
	}
}

func TestModelWatchReportWithoutTable(t *testing.T) {
	setupModelWatchDB(t)
	text, alarm, err := modelWatchReport(analyticsDB, 24)
	if err != nil || alarm || !strings.Contains(text, "ещё не было") {
		t.Fatalf("alarm=%v err=%v %q", alarm, err, text)
	}
}

func TestModelWatchReportIgnoresOutOfScopeRows(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	for i := 0; i < 6; i++ {
		analyticsDB.Exec(`INSERT INTO model_watch_events (tag, client_model, upstream_model, status, prompt_tokens, completion_tokens)
			VALUES ('chatgpt','gpt-4.1-mini','gpt-6-luna','ok',8664,2434)`)
	}
	text, alarm, _ := modelWatchReport(analyticsDB, 24)
	if alarm || strings.Contains(text, "chatgpt") {
		t.Fatalf("out-of-scope rows reported:\n%s", text)
	}
}

func TestModelWatchVerbatimMirrorsApp(t *testing.T) {
	input := "=== PART 1 ===\nТвоя Луна в Раке даёт глубокую «эмоциональную» чуткость.\u00a0Это   редкий дар.\n=== PART 2 ===\n事业整体相对平稳，适合处理既有任务、展示成果、修正文案或推进专业沟通。\n"
	reply := `{"1":["Твоя Луна в Раке даёт глубокую эмоциональную чуткость.","Твоя Луна в Раке дарит глубокую чуткость к людям.","коротко"],` +
		`"2":["事业整体相对平稳，适合处理既有任务、展示成果、修正文案或推进专业沟通。","Твоя Луна в Раке даёт глубокую эмоциональную чуткость."],"3":[]}`
	checked, found, shown := modelWatchVerbatim(modelWatchHighlightGroups(reply), input)
	// "коротко" (< 20) skipped, the repeat skipped; quotes and nbsp normalised as in the app.
	if checked != 3 || found != 2 || shown != 2 {
		t.Fatalf("checked=%d found=%d shown=%d, want 3/2/2", checked, found, shown)
	}
	// the app keeps at most 3 cards per group
	many := `{"1":["Солнце в десятом доме даёт заметную карьеру.","Солнце в десятом доме даёт заметную славу.",` +
		`"Солнце в десятом доме даёт заметный успех.","Солнце в десятом доме даёт заметный рост."],"2":[],"3":[]}`
	text := "Солнце в десятом доме даёт заметную карьеру. Солнце в десятом доме даёт заметную славу. " +
		"Солнце в десятом доме даёт заметный успех. Солнце в десятом доме даёт заметный рост."
	if c, f, s := modelWatchVerbatim(modelWatchHighlightGroups(many), text); c != 4 || f != 4 || s != 3 {
		t.Fatalf("cap: %d/%d/%d, want 4/4/3", c, f, s)
	}
	if g := modelWatchHighlightGroups(`{"a":["x"],"b":[],"c":["y"]}`); len(g) != 3 || g[0][0] != "x" || g[2][0] != "y" {
		t.Fatalf("fallback keys: %v", g)
	}
	if g := modelWatchHighlightGroups(`{"part1":["p"],"third_2":["q"]}`); g[0][0] != "p" || g[1][0] != "q" {
		t.Fatalf("alt names: %v", g)
	}
}

func TestModelWatchVerbatimAlarms(t *testing.T) {
	base := modelWatchStats{calls: 20, vbCalls: 20, vbLong: 20, vbChecked: 100, vbFound: 95, vbShown: 60, vbZero: 0}
	same := base
	if a := modelWatchAlarms(base, same); len(a) != 0 {
		t.Fatalf("equal shares raised %v", a)
	}
	worse := base
	worse.vbFound = 80
	if a := strings.Join(modelWatchAlarms(base, worse), ";"); !strings.Contains(a, "дословных предложений") {
		t.Fatalf("lower verbatim share must alarm: %q", a)
	}
	slight := base
	slight.vbFound = 94 // 1 p.p. down: under the tolerance
	if a := modelWatchAlarms(base, slight); len(a) != 0 {
		t.Fatalf("a 1 p.p. dip must not alarm: %v", a)
	}
	three := base
	three.vbFound = 92 // 3 p.p. down
	if a := strings.Join(modelWatchAlarms(base, three), ";"); !strings.Contains(a, "дословных предложений") {
		t.Fatalf("a 3 p.p. drop must alarm: %q", a)
	}
	blank := base
	blank.vbZero = 2 // 10 % of readings with no cards, before 0 %
	if a := strings.Join(modelWatchAlarms(base, blank), ";"); !strings.Contains(a, "без единой карточки") {
		t.Fatalf("no-cards alarm: %q", a)
	}
	small := modelWatchStats{calls: 20, vbCalls: 20, vbChecked: 5, vbFound: 1}
	if a := modelWatchAlarms(modelWatchStats{vbChecked: 5, vbFound: 5}, small); strings.Contains(strings.Join(a, ";"), "дословных") {
		t.Fatalf("under %d sentences the share is not judged: %v", modelWatchMinVerbatim, a)
	}
}

func TestModelWatchRecordsVerbatimAndFullInput(t *testing.T) {
	setupModelWatchDB(t)
	long := strings.Repeat("Солнце в десятом доме даёт заметную карьеру. ", 200) // > 2 KB
	msgs := []map[string]string{{"role": "user", "content": long}}
	modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "chatgpt", "highlights", msgs).
		done("ok", `{"1":["Солнце в десятом доме даёт заметную карьеру."],"2":["Выдуманная фраза, которой нет в тексте."],"3":[]}`, 10, 5, 0)
	waitRows(t, 1)
	var c, f, sh int
	analyticsDB.QueryRow(`SELECT vb_checked, vb_found, vb_shown FROM model_watch_events`).Scan(&c, &f, &sh)
	if c != 2 || f != 1 || sh != 1 {
		t.Fatalf("vb %d/%d/%d", c, f, sh)
	}
	time.Sleep(200 * time.Millisecond)
	files, _ := filepath.Glob(filepath.Join(modelWatchDir, "highlights__*.json"))
	b, _ := os.ReadFile(files[0])
	if !strings.Contains(string(b), `"verbatim_found": 1`) || len(b) < len(long) {
		t.Fatalf("sample lacks the whole input or verbatim (%d bytes)", len(b))
	}
}

func TestModelWatchMigratesFirstDeployTable(t *testing.T) {
	setupModelWatchDB(t)
	// the table as the first deploy (28.11 16:45) created it, without vb_*
	if _, err := analyticsDB.Exec(`CREATE TABLE model_watch_events (id INTEGER PRIMARY KEY AUTOINCREMENT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP, tag TEXT NOT NULL, client_model TEXT NOT NULL,
		upstream_model TEXT NOT NULL, status TEXT NOT NULL, json_ok INTEGER DEFAULT -1, items INTEGER DEFAULT 0,
		content_len INTEGER DEFAULT 0, prompt_tokens INTEGER DEFAULT 0, completion_tokens INTEGER DEFAULT 0,
		cached_tokens INTEGER DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	analyticsDB.Exec(`INSERT INTO model_watch_events (tag, client_model, upstream_model, status) VALUES ('highlights','gpt-4.1-mini','gpt-4.1-mini','ok')`)
	if _, _, err := modelWatchReport(analyticsDB, 24); err != nil {
		t.Fatalf("report on the old table: %v", err)
	}
	if err := ensureModelWatchTable(); err != nil {
		t.Fatal(err)
	}
	var n int
	analyticsDB.QueryRow(`SELECT count(*) FROM pragma_table_info('model_watch_events') WHERE name IN ('vb_checked','vb_found','vb_shown')`).Scan(&n)
	if n != 3 {
		t.Fatalf("migrated columns = %d", n)
	}
	var vb int
	analyticsDB.QueryRow(`SELECT vb_checked FROM model_watch_events`).Scan(&vb)
	if vb != -1 {
		t.Fatalf("old rows must read vb_checked=-1, got %d", vb)
	}
}

func TestModelWatchFirstDayBaseline(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	ins := func(age string, found int) {
		analyticsDB.Exec(`INSERT INTO model_watch_events (created_at, tag, client_model, upstream_model, status, json_ok, items, vb_checked, vb_found, vb_shown)
			VALUES (datetime('now', ?), 'highlights','gpt-4.1-mini','gpt-6-luna','ok',1,10,10,?,3)`, age, found)
	}
	for i := 0; i < 6; i++ {
		ins("-60 hours", 9) // first day of the replacement: 90 %
	}
	for i := 0; i < 6; i++ {
		ins("-2 hours", 9)
	}
	text, alarm, err := modelWatchReport(analyticsDB, 24)
	if err != nil || alarm || !strings.Contains(text, "первые сутки 90 %") {
		t.Fatalf("equal share: alarm=%v err=%v\n%s", alarm, err, text)
	}
	for i := 0; i < 6; i++ {
		ins("-1 hours", 5)
	}
	text, alarm, _ = modelWatchReport(analyticsDB, 24)
	if !alarm || !strings.Contains(text, "первые сутки новой модели 90 %") {
		t.Fatalf("lower share must alarm:\n%s", text)
	}
}

func TestModelWatchFirstDayNotReadyWhileOverlapping(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	for i := 0; i < 6; i++ {
		analyticsDB.Exec(`INSERT INTO model_watch_events (tag, client_model, upstream_model, status, json_ok, items, vb_checked, vb_found, vb_shown)
			VALUES ('highlights','gpt-4.1-mini','gpt-6-luna','ok',1,10,10,5,3)`)
	}
	text, alarm, _ := modelWatchReport(analyticsDB, 24)
	if alarm || !strings.Contains(text, "ещё не готова") {
		t.Fatalf("first day overlaps the window:\n%s", text)
	}
}

func TestModelWatchProblemSamplesAndCap(t *testing.T) {
	setupModelWatchDB(t)
	msgs := []map[string]string{{"role": "user", "content": "in"}}
	call := func(content string) {
		modelWatchStart("gpt-4o-mini", "gpt-6-luna", "claim_audit", "claim_audit", msgs).done("ok", content, 10, 10, 0)
	}
	for i := 0; i < 4; i++ {
		call(`{"claims":[1]}`) // good: only the first 3 are kept
	}
	for i := 0; i < 25; i++ {
		call(`{"claims":[{"type":"position","quote":"cut`) // cut at the token limit
	}
	waitRows(t, 29)
	time.Sleep(300 * time.Millisecond)
	normal, _ := filepath.Glob(filepath.Join(modelWatchDir, "claim_audit__gpt-6-luna__[0-9]*.json"))
	problems, _ := filepath.Glob(filepath.Join(modelWatchDir, "claim_audit__gpt-6-luna__problem-*.json"))
	if len(normal) != 3 || len(problems) != modelWatchProblemCap {
		t.Fatalf("normal=%d problems=%d", len(normal), len(problems))
	}
}

func TestModelWatchDirCap(t *testing.T) {
	setupModelWatchDB(t)
	big := make([]byte, modelWatchDirCapBytes)
	os.WriteFile(filepath.Join(modelWatchDir, "filler.json"), big, 0o644)
	modelWatchStart("gpt-4o-mini", "gpt-6-luna", "claim_audit", "claim_audit", nil).done("ok", `{"claims":[]}`, 1, 1, 0)
	waitRows(t, 1)
	time.Sleep(200 * time.Millisecond)
	if files, _ := filepath.Glob(filepath.Join(modelWatchDir, "claim_audit__*.json")); len(files) != 0 {
		t.Fatalf("over the 2 MB cap a sample was still written: %v", files)
	}
}

func TestModelWatchGroundingLine(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	add := func(ct, age string) {
		analyticsDB.Exec(`INSERT INTO api_calls (device_id, call_type, model, created_at) VALUES ('d', ?, 'm', datetime('now', ?))`, ct, age)
	}
	analyticsDB.Exec(`INSERT INTO model_watch_events (created_at, tag, client_model, upstream_model, status)
		VALUES (datetime('now','-3 hours'),'claim_audit','gpt-4o-mini','gpt-6-luna','ok')`)
	for i := 0; i < 10; i++ {
		add("claim_audit", "-2 days")
	}
	for i := 0; i < 2; i++ {
		add("grounding_fix", "-2 days")
	}
	for i := 0; i < 4; i++ {
		add("claim_audit", "-1 hours")
	}
	for i := 0; i < 3; i++ {
		add("grounding_fix", "-1 hours")
	}
	add("grounding_fix", "-9 days") // outside the 7-day base
	line, err := modelWatchGroundingLine(analyticsDB, "gpt-4o-mini", "gpt-6-luna", 24)
	if err != nil || !strings.Contains(line, "до 0.20 (2/10 за 7 дней), после 0.75 (3/4)") {
		t.Fatalf("line=%q err=%v", line, err)
	}
}

func seedDayCost(t *testing.T, tags []string) {
	t.Helper()
	old := map[string]string{"claim_audit": "gpt-4o-mini", "highlights": "gpt-4.1-mini"}
	tok := map[string][2]int{"claim_audit": {2000, 600}, "highlights": {2300, 350}}
	luna := map[string][2]int{"claim_audit": {3000, 1000}, "highlights": {2300, 300}}
	for _, tag := range tags {
		for i := 0; i < 14; i++ { // 2 a day over the 7 days before the switch
			analyticsDB.Exec(`INSERT INTO api_calls (device_id, call_type, model, created_at, prompt_tokens, completion_tokens, cached_tokens, client_tag)
				VALUES ('d', ?, ?, datetime('now', '-3 days'), ?, ?, 0, '')`, tag, old[tag], tok[tag][0], tok[tag][1])
		}
		for i := 0; i < 6; i++ {
			analyticsDB.Exec(`INSERT INTO model_watch_events (created_at, tag, client_model, upstream_model, status, json_ok, items, prompt_tokens, completion_tokens, cached_tokens)
				VALUES (datetime('now', '-1 hours'), ?, ?, 'gpt-6-luna', 'ok', 1, 5, ?, ?, 0)`, tag, old[tag], luna[tag][0], luna[tag][1])
		}
	}
}

// noAcceptedDay: the old-model rule (no owner-accepted level) for a test.
func noAcceptedDay(t *testing.T) {
	t.Helper()
	old := modelWatchAcceptedDay
	modelWatchAcceptedDay = modelWatchAccepted{}
	t.Cleanup(func() { modelWatchAcceptedDay = old })
}

func TestModelWatchDailyCostAcrossTypes(t *testing.T) {
	noAcceptedDay(t)
	setupModelWatchDB(t)
	ensureModelWatchTable()
	seedDayCost(t, []string{"claim_audit", "highlights"})
	text, alarm, err := modelWatchReport(analyticsDB, 24)
	// claim_audit costs more per call (0.00066 → 0.000875), highlights less
	// (0.00148 → 0.0004375); at 2 calls a day each the total is lower.
	if err != nil || alarm || !strings.Contains(text, "сумма в сутки по 2 типам") ||
		!strings.Contains(text, "до $0.0043, после $0.0026") || strings.Contains(text, "ТРЕВОГА") {
		t.Fatalf("alarm=%v err=%v\n%s", alarm, err, text)
	}
}

func TestModelWatchDailyCostAlarm(t *testing.T) {
	noAcceptedDay(t)
	setupModelWatchDB(t)
	ensureModelWatchTable()
	seedDayCost(t, []string{"claim_audit"})
	text, alarm, _ := modelWatchReport(analyticsDB, 24)
	if !alarm || !strings.Contains(text, "ТРЕВОГА A270 цена: сумма в сутки $0.0018 (было $0.0013)") {
		t.Fatalf("a dearer total must alarm:\n%s", text)
	}
}

func TestModelWatchZeroClaimsLine(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	analyticsDB.Exec(`INSERT INTO model_watch_events (created_at, tag, client_model, upstream_model, status)
		VALUES (datetime('now','-3 hours'),'claim_audit','gpt-4o-mini','gpt-6-luna','ok')`)
	add := func(model, age string, ct int) {
		analyticsDB.Exec(`INSERT INTO api_calls (device_id, call_type, model, created_at, completion_tokens) VALUES ('d','claim_audit',?,datetime('now',?),?)`, model, age, ct)
	}
	for i := 0; i < 19; i++ {
		add("gpt-4o-mini", "-2 days", 600)
	}
	add("gpt-4o-mini", "-2 days", 7)
	add("gpt-6-luna", "-1 hours", 7)
	add("gpt-6-luna", "-1 hours", 900)
	line, _, err := modelWatchZeroClaimsLine(analyticsDB, "gpt-4o-mini", "gpt-6-luna", 24)
	if err != nil || !strings.Contains(line, "до 1 из 20 (5.0 %), после 1 из 2 (50.0 %)") {
		t.Fatalf("line=%q err=%v", line, err)
	}
}

func TestModelWatchNoClaimsIsProblemSample(t *testing.T) {
	setupModelWatchDB(t)
	msgs := []map[string]string{{"role": "user", "content": "long natal reading"}}
	for i := 0; i < 3; i++ {
		modelWatchStart("gpt-4o-mini", "gpt-6-luna", "claim_audit", "claim_audit", msgs).done("ok", `{"claims":[{"type":"position"}]}`, 10, 10, 0)
		modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "highlights", "highlights", msgs).done("ok", `{"1":["a"],"2":[],"3":[]}`, 10, 10, 0)
	}
	waitRows(t, 6) // samples are written asynchronously: let the first 3 land first
	time.Sleep(300 * time.Millisecond)
	modelWatchStart("gpt-4o-mini", "gpt-6-luna", "claim_audit", "claim_audit", msgs).done("ok", `{"claims":[]}`, 10, 7, 0)
	modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "highlights", "highlights", msgs).done("ok", `{"1":[],"2":[],"3":[]}`, 10, 7, 0)
	waitRows(t, 8)
	time.Sleep(300 * time.Millisecond)
	ca, _ := filepath.Glob(filepath.Join(modelWatchDir, "claim_audit__gpt-6-luna__problem-*.json"))
	hl, _ := filepath.Glob(filepath.Join(modelWatchDir, "highlights__gpt-6-luna__problem-*.json"))
	if len(ca) != 1 || len(hl) != 0 {
		t.Fatalf("claim_audit problems=%d highlights problems=%d, want 1/0", len(ca), len(hl))
	}
	b, _ := os.ReadFile(ca[0])
	if !strings.Contains(string(b), `"problem": "no_claims"`) || !strings.Contains(string(b), "long natal reading") {
		t.Fatalf("sample: %s", b)
	}
}

func TestModelWatchLongInputNoClaimsAlarm(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	analyticsDB.Exec(`INSERT INTO model_watch_events (created_at, tag, client_model, upstream_model, status)
		VALUES (datetime('now','-3 hours'),'claim_audit','gpt-4o-mini','gpt-6-luna','ok')`)
	add := func(model, age string, pt, ct int) {
		analyticsDB.Exec(`INSERT INTO api_calls (device_id, call_type, model, created_at, prompt_tokens, completion_tokens)
			VALUES ('d','claim_audit',?,datetime('now',?),?,?)`, model, age, pt, ct)
	}
	for i := 0; i < 40; i++ {
		add("gpt-4o-mini", "-2 days", 2500, 600) // long inputs, never empty
	}
	add("gpt-4o-mini", "-2 days", 900, 7) // a short one may be empty
	add("gpt-6-luna", "-1 hours", 900, 7)
	add("gpt-6-luna", "-1 hours", 2500, 900)
	line, alarm, _ := modelWatchZeroClaimsLine(analyticsDB, "gpt-4o-mini", "gpt-6-luna", 24)
	if alarm != "" || !strings.Contains(line, "до 0 из 40 (0.0 %), после 0 из 1 (0.0 %)") {
		t.Fatalf("short empty reply must not alarm: %q\n%s", alarm, line)
	}
	add("gpt-6-luna", "-1 hours", 5127, 7)
	line, alarm, _ = modelWatchZeroClaimsLine(analyticsDB, "gpt-4o-mini", "gpt-6-luna", 24)
	if !strings.Contains(alarm, "1 из 2 (50.0 %), было 0 из 40") {
		t.Fatalf("long empty reply must alarm: %q\n%s", alarm, line)
	}
}

func TestModelWatchSampleKeepsUsageAndFinish(t *testing.T) {
	setupModelWatchDB(t)
	c := modelWatchStart("gpt-4o-mini", "gpt-6-luna", "claim_audit", "claim_audit", []map[string]string{{"role": "user", "content": "x"}})
	c.setMeta("stop", map[string]interface{}{"completion_tokens": 7.0,
		"completion_tokens_details": map[string]interface{}{"reasoning_tokens": 0.0}})
	c.done("ok", `{"claims":[]}`, 10, 7, 0)
	waitRows(t, 1)
	time.Sleep(200 * time.Millisecond)
	files, _ := filepath.Glob(filepath.Join(modelWatchDir, "claim_audit__*.json"))
	if len(files) != 1 {
		t.Fatalf("files %v", files)
	}
	b, _ := os.ReadFile(files[0])
	if !strings.Contains(string(b), `"finish_reason": "stop"`) || !strings.Contains(string(b), `"reasoning_tokens": 0`) {
		t.Fatalf("sample: %s", b)
	}
	var nilCall *modelWatchCall
	nilCall.setMeta("stop", nil) // must not panic
}

func TestModelWatchFramedSamplesAndComparison(t *testing.T) {
	setupModelWatchDB(t)
	msgs := []map[string]string{{"role": "user", "content": "long reading"}}
	call := func(framed bool, content string, pt int) {
		c := modelWatchStart("gpt-4o-mini", "gpt-6-luna", "claim_audit", "claim_audit", msgs)
		c.setFramed(framed)
		c.done("ok", content, pt, 10, 0)
	}
	for i := 0; i < 3; i++ {
		call(false, `{"claims":[{"type":"position"}]}`, 2500)
	}
	waitRows(t, 3)
	time.Sleep(200 * time.Millisecond)
	call(false, `{"claims":[]}`, 5127) // before the fix: long and empty
	call(true, `{"claims":[{"type":"house"}]}`, 2600)
	waitRows(t, 5)
	time.Sleep(300 * time.Millisecond)
	framed, _ := filepath.Glob(filepath.Join(modelWatchDir, "claim_audit__gpt-6-luna_frame__[0-9]*.json"))
	if len(framed) != 1 {
		t.Fatalf("framed samples %d, want 1 (first 3 start again after the fix)", len(framed))
	}
	line, err := modelWatchFrameLine(analyticsDB, "gpt-4o-mini", "gpt-6-luna")
	if err != nil || !strings.Contains(line, "0 утверждений при входе ≥ 2000 — 1 из 4 / 0 из 1") {
		t.Fatalf("line=%q err=%v", line, err)
	}
}

func TestModelWatchDailyCostAcceptedLevel(t *testing.T) {
	old := modelWatchAcceptedDay
	t.Cleanup(func() { modelWatchAcceptedDay = old })
	// after = $0.0018/day, old model $0.0013/day (see TestModelWatchDailyCostAlarm)
	modelWatchAcceptedDay = modelWatchAccepted{usd: 0.0017, note: "принято в тесте"}
	setupModelWatchDB(t)
	ensureModelWatchTable()
	seedDayCost(t, []string{"claim_audit"})
	text, alarm, _ := modelWatchReport(analyticsDB, 24)
	if alarm || strings.Contains(text, "ТРЕВОГА A270 цена") || !strings.Contains(text, "до $0.0013, после $0.0018") ||
		!strings.Contains(text, "принятый уровень: $0.0017 в сутки — принято в тесте; тревога — выше $0.0019 (+10 %)") {
		t.Fatalf("within 10 %% of the accepted level must not alarm, and both lines stay:\n%s", text)
	}
	modelWatchAcceptedDay = modelWatchAccepted{usd: 0.0015, note: "принято в тесте"}
	text, alarm, _ = modelWatchReport(analyticsDB, 24)
	if !alarm || !strings.Contains(text, "ТРЕВОГА A270 цена: сумма в сутки $0.0018 — выше принятого владельцем уровня $0.0015 больше чем на 10 % (старая модель $0.0013)") {
		t.Fatalf("over the accepted level + 10 %% must alarm:\n%s", text)
	}
}

func TestModelWatchShortHighlightsKeptOutOfNoCards(t *testing.T) {
	var s modelWatchStats
	// a short reading with no cards (input < modelWatchHighlightsShort) …
	s.add(modelWatchRow{tag: "highlights", status: "ok", jsonOK: 1, pt: modelWatchHighlightsShort - 1, vbChecked: 0})
	// … and a long one with cards
	s.add(modelWatchRow{tag: "highlights", status: "ok", jsonOK: 1, pt: modelWatchHighlightsShort, vbChecked: 3, vbFound: 3, vbShown: 3})
	if s.vbZero != 0 || s.vbLong != 1 || s.vbShort != 1 || s.vbShortZero != 1 || s.vbCalls != 2 {
		t.Fatalf("%+v", s)
	}
	after := modelWatchStats{calls: 20, vbCalls: 20, vbLong: 10, vbShort: 10, vbShortZero: 10, vbChecked: 100, vbFound: 95, vbShown: 30}
	if a := modelWatchAlarms(modelWatchStats{calls: 20, vbCalls: 20, vbLong: 20, vbChecked: 100, vbFound: 95, vbShown: 60}, after); len(a) != 0 {
		t.Fatalf("short readings without cards must not alarm: %v", a)
	}
	// a long reading with no cards still counts
	var l modelWatchStats
	l.add(modelWatchRow{tag: "highlights", status: "ok", jsonOK: 1, pt: 2000, vbChecked: 0})
	if l.vbZero != 1 || l.vbLong != 1 {
		t.Fatalf("%+v", l)
	}
}

func TestModelWatchLongHighlightsNoCardsIsProblemSample(t *testing.T) {
	setupModelWatchDB(t)
	msgs := []map[string]string{{"role": "user", "content": "долгий разбор натальной карты"}}
	for i := 0; i < 3; i++ {
		modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "highlights", "highlights", msgs).done("ok", `{"1":["a"],"2":[],"3":[]}`, 1200, 10, 0)
	}
	waitRows(t, 3)
	time.Sleep(300 * time.Millisecond)
	// short input with no cards — honest, not a problem
	modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "highlights", "highlights", msgs).done("ok", `{"1":[],"2":[],"3":[]}`, modelWatchHighlightsShort-1, 13, 0)
	// long input with no cards — a problem sample with the input and the raw reply
	modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "highlights", "highlights", msgs).done("ok", `{"1":[],"2":[],"3":[]}`, modelWatchHighlightsShort, 13, 0)
	waitRows(t, 5)
	time.Sleep(300 * time.Millisecond)
	hl, _ := filepath.Glob(filepath.Join(modelWatchDir, "highlights__gpt-6-luna__problem-*.json"))
	if len(hl) != 1 {
		t.Fatalf("highlights problem samples=%d, want 1 (only the long one)", len(hl))
	}
	b, _ := os.ReadFile(hl[0])
	for _, want := range []string{`"problem": "no_cards"`, "долгий разбор натальной карты", `{\"1\":[],\"2\":[],\"3\":[]}`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("sample lacks %s:\n%s", want, b)
		}
	}
}

// A270 30.11.2026: an analysed empty reply stays in the denominator but no
// longer feeds the alarm; a new one does.
func TestModelWatchZeroClaimsAcknowledged(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	saved := modelWatchZeroAck
	t.Cleanup(func() { modelWatchZeroAck = saved })
	modelWatchZeroAck = map[int64]string{900001: "known"}
	analyticsDB.Exec(`INSERT INTO model_watch_events (created_at, tag, client_model, upstream_model, status)
		VALUES (datetime('now','-3 hours'),'claim_audit','gpt-4o-mini','gpt-6-luna','ok')`)
	add := func(id int64, model, age string, pt, ct int) {
		if _, err := analyticsDB.Exec(`INSERT INTO api_calls (id, device_id, call_type, model, created_at, prompt_tokens, completion_tokens)
			VALUES (?, 'd','claim_audit',?,datetime('now',?),?,?)`, id, model, age, pt, ct); err != nil {
			t.Fatal(err)
		}
	}
	for i := int64(0); i < 50; i++ {
		add(100+i, "gpt-4o-mini", "-2 days", 2500, 600)
	}
	add(900001, "gpt-6-luna", "-1 hours", 5904, 7) // acknowledged
	for i := int64(0); i < 9; i++ {
		add(900100+i, "gpt-6-luna", "-1 hours", 2500, 1500)
	}
	line, alarm, err := modelWatchZeroClaimsLine(analyticsDB, "gpt-4o-mini", "gpt-6-luna", 24)
	if err != nil || alarm != "" || !strings.Contains(line, "после 0 из 10 (0.0 %)") ||
		!strings.Contains(line, "разобраны вручную и не в счёт: 1") {
		t.Fatalf("acknowledged case must not alarm: alarm=%q err=%v\n%s", alarm, err, line)
	}
	add(900200, "gpt-6-luna", "-1 hours", 3000, 7) // a NEW empty reply
	line, alarm, _ = modelWatchZeroClaimsLine(analyticsDB, "gpt-4o-mini", "gpt-6-luna", 24)
	if alarm == "" || !strings.Contains(line, "после 1 из 11") {
		t.Fatalf("a new empty reply must alarm: alarm=%q\n%s", alarm, line)
	}
}

func TestModelWatchVerbatimFellTolerance(t *testing.T) {
	for _, c := range []struct {
		base, now float64
		want      bool
	}{{0.98, 0.98, false}, {0.984, 0.976, false}, {0.98, 0.97, false}, {0.97, 0.95, true}, {0.98, 0.95, true}, {0.90, 0.95, false}} {
		if got := modelWatchVerbatimFell(c.base, c.now); got != c.want {
			t.Errorf("fell(%v, %v) = %v, want %v", c.base, c.now, got, c.want)
		}
	}
}

func TestModelWatchFirstDayTolerance(t *testing.T) {
	setupModelWatchDB(t)
	ensureModelWatchTable()
	ins := func(age string, n, found int) {
		for i := 0; i < n; i++ {
			analyticsDB.Exec(`INSERT INTO model_watch_events (created_at, tag, client_model, upstream_model, status, json_ok, items, vb_checked, vb_found, vb_shown)
				VALUES (datetime('now', ?), 'highlights','gpt-4.1-mini','gpt-6-luna','ok',1,10,100,?,3)`, age, found)
		}
	}
	ins("-60 hours", 1, 98) // first day of the replacement: 98 %
	ins("-2 hours", 1, 97)  // window 97 %: 1 p.p. down
	text, alarm, err := modelWatchReport(analyticsDB, 24)
	if err != nil || alarm || strings.Contains(text, "ТРЕВОГА") || !strings.Contains(text, "первые сутки 98 %") {
		t.Fatalf("1 p.p. dip must not alarm: alarm=%v err=%v\n%s", alarm, err, text)
	}
	ins("-1 hours", 1, 93) // window (97+93)/200 = 95 %: 3 p.p. down
	text, alarm, _ = modelWatchReport(analyticsDB, 24)
	if !alarm || !strings.Contains(text, "ТРЕВОГА A270 highlights: дословных предложений highlights 95 % (первые сутки новой модели 98 %)") {
		t.Fatalf("3 p.p. drop must alarm:\n%s", text)
	}
}

// A270 04.12.2026: the «дословных предложений» alarm arrived without samples.
// A highlights reply with a sentence the app drops as not verbatim is now a
// problem sample of its own kind, naming the missing sentence.
func TestModelWatchNotVerbatimIsProblemSample(t *testing.T) {
	setupModelWatchDB(t)
	in := "Saturn in the tenth house brings steady work. Venus in the seventh softens partnerships."
	msgs := []map[string]string{{"role": "user", "content": in}}
	good := `{"1":["Saturn in the tenth house brings steady work."],"2":[],"3":[]}`
	for i := 0; i < 3; i++ {
		modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "highlights", "highlights", msgs).done("ok", good, 1200, 10, 0)
	}
	waitRows(t, 3)
	time.Sleep(300 * time.Millisecond)
	bad := `{"1":["Saturn in the tenth house brings steady work.","Mars in the first house makes you bold."],"2":[],"3":[]}`
	modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "highlights", "highlights", msgs).done("ok", bad, 1200, 20, 0)
	waitRows(t, 4)
	time.Sleep(300 * time.Millisecond)
	nv, _ := filepath.Glob(filepath.Join(modelWatchDir, "highlights__gpt-6-luna__problem-not_verbatim-*.json"))
	if len(nv) != 1 {
		t.Fatalf("not_verbatim samples=%d, want 1", len(nv))
	}
	b, _ := os.ReadFile(nv[0])
	var got map[string]interface{}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	miss, _ := got["verbatim_missing"].([]interface{})
	if got["problem"] != "not_verbatim" || len(miss) != 1 || miss[0] != "Mars in the first house makes you bold." {
		t.Fatalf("sample: problem=%v missing=%v", got["problem"], miss)
	}
}

// Its own pool: a day of misses must not eat the quota of the rarer problems.
func TestModelWatchNotVerbatimPoolKeepsNoCards(t *testing.T) {
	setupModelWatchDB(t)
	in := "Saturn in the tenth house brings steady work."
	msgs := []map[string]string{{"role": "user", "content": in}}
	good := `{"1":["Saturn in the tenth house brings steady work."],"2":[],"3":[]}`
	bad := `{"1":["Saturn in the tenth house brings steady work.","Mars in the first house makes you bold."],"2":[],"3":[]}`
	n := 0
	for i := 0; i < 3; i++ {
		modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "highlights", "highlights", msgs).done("ok", good, 1200, 10, 0)
		n++
		waitRows(t, n)
		time.Sleep(50 * time.Millisecond)
	}
	for i := 0; i < modelWatchProblemCap+5; i++ {
		modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "highlights", "highlights", msgs).done("ok", bad, 1200, 20, 0)
		n++
		waitRows(t, n)
		time.Sleep(50 * time.Millisecond)
	}
	modelWatchStart("gpt-4.1-mini", "gpt-6-luna", "highlights", "highlights", msgs).done("ok", `{"1":[],"2":[],"3":[]}`, 1200, 13, 0)
	n++
	waitRows(t, n)
	time.Sleep(300 * time.Millisecond)
	nv, _ := filepath.Glob(filepath.Join(modelWatchDir, "highlights__gpt-6-luna__problem-not_verbatim-*.json"))
	other, _ := filepath.Glob(filepath.Join(modelWatchDir, "highlights__gpt-6-luna__problem-[0-9]*.json"))
	if len(nv) != modelWatchProblemCap || len(other) != 1 {
		t.Fatalf("not_verbatim=%d (want %d) other problems=%d (want 1 no_cards)", len(nv), modelWatchProblemCap, len(other))
	}
	if b, _ := os.ReadFile(other[0]); !strings.Contains(string(b), `"problem": "no_cards"`) {
		t.Fatalf("other pool sample is not no_cards:\n%s", b)
	}
}
