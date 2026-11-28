package main

import (
	"database/sql"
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
	if !strings.Contains(string(b), `"input_excerpt": "the input"`) || !strings.Contains(string(b), `"client_model": "gpt-4o-mini"`) {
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
	check("price", func(s *modelWatchStats) { s.cost = 100 * 0.0009 }, "цена вызова")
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
