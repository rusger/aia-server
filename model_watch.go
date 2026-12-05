package main

// A270 «умный сторож» (owner 28.11.2026: «переводите все на новые модели…
// поставьте сторожа… сразу пришлёт образцы… не надо переплачивать отдельным
// тестом»). OpenAI shuts down gpt-4o-mini / gpt-4.1-mini / gpt-4.1 on
// 14.01.2027; the proxy remaps them to gpt-6-luna (model_remap.go). This file
// watches the proxied calls of the call types switched on 28.11.2026
// (modelWatchTags: claim_audit, highlights, marathon_report) whose CLIENT
// asked for one of those models — before the switch (upstream = the old
// model, the baseline) and after it (upstream = the replacement) — at no
// extra model cost. The main answer and the judge (switched 18.11, A118) are
// NOT watched: there is no valid "before" for them here.
//
//   - one row per call in model_watch_events (outcome, whether the reply is
//     the JSON the app parses, how many items it holds, for highlights how
//     many sentences occur verbatim in the input — the app shows only those —
//     tokens), kept 14 days;
//   - the first 3 replies per (tag, upstream model) as sample files in
//     MODEL_WATCH_DIR (default logs/a270-watch), with the whole input (≤64 KB)
//     — never more than 3, restarts included;
//   - `astrolog_api a270-watch [hours]` (read-only DB) compares the two and
//     prints ТРЕВОГА lines (exit 3) when the switch made things worse.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var modelWatchOld = map[string]bool{"gpt-4o-mini": true, "gpt-4.1-mini": true, "gpt-4.1": true}

// modelWatchTags: the call types switched on 28.11.2026. The main answer and
// the judge moved to gpt-6-luna on 18.11 (A118); watching them here would
// compare them with untagged highlights of old builds — a false baseline.
var modelWatchTags = map[string]bool{"claim_audit": true, "highlights": true, "marathon_report": true}

const (
	modelWatchSamples     = 3
	modelWatchProblemCap  = 20      // problem replies kept per (tag, upstream model)
	modelWatchDirCapBytes = 2 << 20 // the whole sample directory (coordinator 28.11: ≤ 2 MB)
	modelWatchInputBytes  = 65536
	modelWatchReplyBytes  = 32768
	modelWatchKeepDays    = 14
	modelWatchMinCalls    = 5  // fewer calls than this → ratios are not judged
	modelWatchMinVerbatim = 10 // sentences per side before the verbatim share is judged
	// modelWatchVerbatimDrop: the verbatim share alarms only when it fell by at
	// least this much (2 p.p., the same 2 % as modelWatchFailFloor). A strict
	// "lower" raised 98 % vs 98 % (coordinator 01.12.2026 12:40, A270).
	modelWatchVerbatimDrop = 0.02
	modelWatchRatioLimit   = 1.5  // items per reply moved more than this → alarm
	modelWatchFailFloor    = 0.02 // failure shares under 2 % never alarm
	modelWatchFailMultiple = 2.0
)

var (
	modelWatchDir       = envDefault("MODEL_WATCH_DIR", "logs/a270-watch")
	modelWatchTableOnce sync.Once
	modelWatchTableErr  error
	modelWatchSampleMu  sync.Mutex
	modelWatchPruneMu   sync.Mutex
	modelWatchPrunedAt  time.Time
)

type modelWatchCall struct {
	tag, clientModel, upstreamModel string
	input                           string // last user message, whole (≤64 KB)
	finishReason                    string
	framed                          bool        // claim_audit_frame.go applied to this call
	split                           bool        // claim_audit_split.go ran on the reply
	splitAdded                      int         // twins it added
	modelReply                      string      // the reply before the split (sign coverage)
	usage                           interface{} // the upstream usage object as returned
}

// setMeta records finish_reason and the whole usage object (reasoning
// tokens, if the API reports them) for the sample — coordinator 28.11 18:20:
// is the budget going into reasoning?
// setFramed marks a call that went out with the server-side claim_audit
// frame (A270, claim_audit_frame.go) — the report compares luna before and
// after the fix, and its samples are kept apart.
func (c *modelWatchCall) setFramed(framed bool) {
	if c != nil {
		c.framed = framed
	}
}

// setSplit records that claim_audit_split.go ran on this reply (and how many
// twins it added) — the report compares sign coverage before/after it.
func (c *modelWatchCall) setSplit(added int, modelReply string) {
	if c != nil {
		c.split, c.splitAdded, c.modelReply = true, added, modelReply
	}
}

func (c *modelWatchCall) setMeta(finishReason string, usage interface{}) {
	if c == nil {
		return
	}
	c.finishReason, c.usage = finishReason, usage
}

// modelWatchStart returns a watch for this call, or nil when the client did
// not ask for a model being shut down (then done() is a no-op).
func modelWatchStart(clientModel, upstreamModel, callType, rawCallType string, messages []map[string]string) *modelWatchCall {
	if !modelWatchOld[clientModel] {
		return nil
	}
	tag := strings.TrimSpace(rawCallType)
	if tag == "" {
		tag = callType
	}
	if !modelWatchTags[tag] {
		return nil
	}
	input := ""
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i]["role"] == "user" {
			input = messages[i]["content"]
			break
		}
	}
	return &modelWatchCall{tag: tag, clientModel: clientModel, upstreamModel: upstreamModel,
		input: clampBytes(input, modelWatchInputBytes)}
}

// done records the outcome. status: ok | transport | read | http_<code> |
// bad_response; an "ok" with blank content is stored as "empty".
func (c *modelWatchCall) done(status, content string, promptTokens, completionTokens, cachedTokens int) {
	if c == nil || analyticsDB == nil {
		return
	}
	if status == "ok" && strings.TrimSpace(content) == "" {
		status = "empty"
	}
	jsonOK, items := -1, 0
	vbChecked, vbFound, vbShown := -1, 0, 0
	signsTotal, signsUnchecked := 0, 0
	if status == "ok" && c.tag == "claim_audit" {
		model := content
		if c.split {
			model = c.modelReply
		}
		signsTotal, signsUnchecked = claimAuditSignCoverage(model, content)
	}
	if status == "ok" {
		jsonOK, items = modelWatchParse(c.tag, content)
		if items >= c.splitAdded {
			items -= c.splitAdded // the model's own claims, not the server's twins
		}
		if c.tag == "highlights" && jsonOK == 1 {
			vbChecked, vbFound, vbShown = modelWatchVerbatim(modelWatchHighlightGroups(content), c.input)
		}
	}
	go func() {
		if err := ensureModelWatchTable(); err != nil {
			return
		}
		if _, err := analyticsDB.Exec(`INSERT INTO model_watch_events
			(tag, client_model, upstream_model, status, json_ok, items, content_len, prompt_tokens, completion_tokens, cached_tokens, vb_checked, vb_found, vb_shown, framed,
			split, signs_total, signs_unchecked)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.tag, c.clientModel, c.upstreamModel, status, jsonOK, items, len(content),
			promptTokens, completionTokens, cachedTokens, vbChecked, vbFound, vbShown, c.framed,
			c.split, signsTotal, signsUnchecked); err != nil {
			log.Printf("⚠️ model_watch insert: %v", err)
		}
		modelWatchPrune()
		if status == "ok" || status == "empty" {
			c.writeSample(status, content, jsonOK, items, vbChecked, vbFound, vbShown, promptTokens, completionTokens)
		}
	}()
}

func ensureModelWatchTable() error {
	modelWatchTableOnce.Do(func() {
		_, modelWatchTableErr = analyticsDB.Exec(`
		CREATE TABLE IF NOT EXISTS model_watch_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			tag TEXT NOT NULL,
			client_model TEXT NOT NULL,
			upstream_model TEXT NOT NULL,
			status TEXT NOT NULL,
			json_ok INTEGER DEFAULT -1,
			items INTEGER DEFAULT 0,
			content_len INTEGER DEFAULT 0,
			prompt_tokens INTEGER DEFAULT 0,
			completion_tokens INTEGER DEFAULT 0,
			cached_tokens INTEGER DEFAULT 0
		);
		CREATE INDEX IF NOT EXISTS idx_model_watch_date ON model_watch_events(created_at);`)
		if modelWatchTableErr != nil {
			log.Printf("❌ model_watch_events create: %v", modelWatchTableErr)
			return
		}
		// Added 28.11 after the first deploy: schema-only ALTER, repeat-safe.
		for _, col := range []string{"vb_checked INTEGER DEFAULT -1", "vb_found INTEGER DEFAULT 0", "vb_shown INTEGER DEFAULT 0", "framed INTEGER DEFAULT 0", "split INTEGER DEFAULT 0", "signs_total INTEGER DEFAULT 0", "signs_unchecked INTEGER DEFAULT 0"} {
			if _, err := analyticsDB.Exec(`ALTER TABLE model_watch_events ADD COLUMN ` + col); err != nil &&
				!strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				log.Printf("⚠️ model_watch_events %s: %v", col, err)
			}
		}
	})
	return modelWatchTableErr
}

// modelWatchPrune keeps the table at 14 days; runs at most once an hour.
func modelWatchPrune() {
	modelWatchPruneMu.Lock()
	if time.Since(modelWatchPrunedAt) < time.Hour {
		modelWatchPruneMu.Unlock()
		return
	}
	modelWatchPrunedAt = time.Now()
	modelWatchPruneMu.Unlock()
	if _, err := analyticsDB.Exec(`DELETE FROM model_watch_events WHERE created_at < datetime('now', ?)`,
		fmt.Sprintf("-%d days", modelWatchKeepDays)); err != nil {
		log.Printf("⚠️ model_watch prune: %v", err)
	}
}

var modelWatchFence = regexp.MustCompile("```(?:json)?\\s*([\\s\\S]*?)```")

// modelWatchJSONObject mirrors the app's lenient read: optional code fence,
// then the outermost {...}.
func modelWatchJSONObject(content string) (map[string]interface{}, bool) {
	s := strings.TrimSpace(content)
	if m := modelWatchFence.FindStringSubmatch(s); m != nil {
		s = strings.TrimSpace(m[1])
	}
	start, end := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if start < 0 || end <= start {
		return nil, false
	}
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(s[start:end+1]), &obj); err != nil {
		return nil, false
	}
	return obj, true
}

// modelWatchParse: json_ok 1/0 and the item count for the two JSON features
// the app parses (claim_audit → "claims" list, as chatgpt_service.dart;
// highlights → sentences in groups "1","2","3", as highlights_service.dart);
// -1 for free-text features.
func modelWatchParse(tag, content string) (int, int) {
	switch tag {
	case "claim_audit":
		obj, ok := modelWatchJSONObject(content)
		if !ok {
			return 0, 0
		}
		claims, ok := obj["claims"].([]interface{})
		if !ok {
			return 0, 0
		}
		return 1, len(claims)
	case "highlights":
		obj, ok := modelWatchJSONObject(content)
		if !ok {
			return 0, 0
		}
		n, lists := 0, 0
		for _, k := range []string{"1", "2", "3"} {
			if l, ok := obj[k].([]interface{}); ok {
				n += len(l)
				lists++
			}
		}
		if lists == 0 { // like the app: the first three keys in sorted order, any naming
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			if len(keys) > 3 {
				keys = keys[:3]
			}
			for _, k := range keys {
				if l, ok := obj[k].([]interface{}); ok {
					n += len(l)
					lists++
				}
			}
		}
		if lists == 0 {
			return 0, 0
		}
		return 1, n
	}
	return -1, 0
}

// modelWatchHighlightGroups mirrors HighlightsService.parseReply
// (my_first_app/lib/services/highlights_service.dart): groups "1","2","3"
// (or third_N / partN); when all three are empty and the object has ≥ 3 keys,
// the first three keys in sorted order. Items are stringified and trimmed.
func modelWatchHighlightGroups(content string) [][]string {
	obj, ok := modelWatchJSONObject(content)
	if !ok {
		return nil
	}
	pick := func(v interface{}) []string {
		l, ok := v.([]interface{})
		if !ok {
			return nil
		}
		out := make([]string, 0, len(l))
		for _, x := range l {
			if str, ok := x.(string); ok {
				out = append(out, strings.TrimSpace(str))
			} else {
				out = append(out, strings.TrimSpace(fmt.Sprint(x)))
			}
		}
		return out
	}
	first := func(keys ...string) interface{} {
		for _, k := range keys {
			if v, ok := obj[k]; ok && v != nil {
				return v
			}
		}
		return nil
	}
	groups := [][]string{}
	empty := true
	for _, k := range []string{"1", "2", "3"} {
		g := pick(first(k, "third_"+k, "part"+k))
		if len(g) > 0 {
			empty = false
		}
		groups = append(groups, g)
	}
	if empty && len(obj) >= 3 {
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		groups = groups[:0]
		for _, k := range keys[:3] {
			groups = append(groups, pick(obj[k]))
		}
	}
	return groups
}

var (
	modelWatchQuotes = regexp.MustCompile(`[«»"“”„]`)
	modelWatchApos   = regexp.MustCompile("[’‘`]")
	modelWatchMarkup = regexp.MustCompile(`\*+|_+`)
	modelWatchSpaces = regexp.MustCompile(`[\t\n\v\f\r \x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]+`) // Dart's \s
)

// modelWatchNorm mirrors HighlightsService._norm.
func modelWatchNorm(s string) string {
	s = modelWatchQuotes.ReplaceAllString(s, "")
	s = modelWatchApos.ReplaceAllString(s, "'")
	s = modelWatchMarkup.ReplaceAllString(s, "")
	s = modelWatchSpaces.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// modelWatchVerbatim mirrors HighlightsService.verify: of the candidate
// sentences the app would consider (normalised length ≥ 20 UTF-16 units, not
// already shown), how many occur verbatim in the input (found, no cap), and
// how many cards the app actually shows (shown: verify keeps at most
// HighlightsService.perGroup = 3 per group and marks only kept ones as seen).
// The input is the request's user message — the three parts the app sent,
// each under a "=== PART N ===" line, i.e. the reading's plain text.
const modelWatchPerGroup = 3 // HighlightsService.perGroup (highlights_service.dart:39)

// modelWatchHighlightsShort: highlights inputs below this many prompt tokens
// (system prompt + a short reading) are kept out of the «без единой
// карточки» alarm — see modelWatchStats.add (coordinator 28.11 20:54).
const modelWatchHighlightsShort = 900

func modelWatchVerbatim(groups [][]string, input string) (checked, found, shown int) {
	hay := modelWatchNorm(input)
	seen := map[string]bool{}
	for i, g := range groups {
		if i >= 3 {
			break
		}
		kept := 0
		for _, c := range g {
			n := modelWatchNorm(c)
			if utf16Len(n) < 20 || seen[n] {
				continue
			}
			checked++
			if !strings.Contains(hay, n) {
				continue
			}
			found++
			if kept < modelWatchPerGroup {
				seen[n] = true
				kept++
			}
		}
		shown += kept
	}
	return checked, found, shown
}

// modelWatchVerbatimMissing: the candidates modelWatchVerbatim counts as
// checked but not found — same filters (first 3 groups, ≥ 20 UTF-16 units,
// a sentence already shown is skipped), normalised as compared.
func modelWatchVerbatimMissing(groups [][]string, input string) []string {
	hay := modelWatchNorm(input)
	seen := map[string]bool{}
	missing := []string{}
	for i, g := range groups {
		if i >= 3 {
			break
		}
		kept := 0
		for _, c := range g {
			n := modelWatchNorm(c)
			if utf16Len(n) < 20 || seen[n] {
				continue
			}
			if !strings.Contains(hay, n) {
				missing = append(missing, n)
				continue
			}
			if kept < modelWatchPerGroup {
				seen[n] = true
				kept++
			}
		}
	}
	return missing
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

var modelWatchUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// modelWatchDirBytes: total size of the sample files.
func modelWatchDirBytes() int64 {
	files, _ := filepath.Glob(filepath.Join(modelWatchDir, "*.json"))
	var n int64
	for _, f := range files {
		if st, err := os.Stat(f); err == nil {
			n += st.Size()
		}
	}
	return n
}

func (c *modelWatchCall) writeSample(status, content string, jsonOK, items, vbChecked, vbFound, vbShown, pt, ct int) {
	modelWatchSampleMu.Lock()
	defer modelWatchSampleMu.Unlock()
	up := c.upstreamModel
	if c.framed {
		up += "_frame" // after the claim_audit fix: first 3 + every problem again
	}
	prefix := modelWatchUnsafe.ReplaceAllString(c.tag, "_") + "__" + modelWatchUnsafe.ReplaceAllString(up, "_") + "__"
	if err := os.MkdirAll(modelWatchDir, 0o755); err != nil {
		log.Printf("⚠️ model_watch sample dir: %v", err)
		return
	}
	// First 3 replies per (tag, model), plus every PROBLEM reply — JSON the
	// app cannot parse (cut at the token limit, garbage) or an empty one — up
	// to modelWatchProblemCap (coordinator 28.11 17:19). The directory never
	// grows past modelWatchDirCapBytes.
	// claim_audit with parsed JSON and no claims: the guard then checks
	// nothing (coordinator 28.11 18:19) — keep its input too.
	problemKind := ""
	switch {
	case status == "empty":
		problemKind = "empty"
	case jsonOK == 0:
		problemKind = "json"
	case c.tag == "claim_audit" && jsonOK == 1 && items == 0:
		problemKind = "no_claims"
	case c.tag == "highlights" && jsonOK == 1 && vbShown == 0 && pt >= modelWatchHighlightsShort:
		// A long reading with no card at all — the «без единой карточки»
		// alarm must come with its sample (owner 28.11 16:19 «сразу пришлёт
		// образцы»; coordinator 29.11 04:07). Short inputs stay out, as in
		// the alarm itself.
		problemKind = "no_cards"
	case c.tag == "highlights" && jsonOK == 1 && vbFound < vbChecked:
		// Sentences the app drops as not verbatim — the «дословных
		// предложений» alarm must come with its samples too (A270 04.12:
		// 96 % vs 98 % arrived with none). Own pool, so a day of misses does
		// not eat the quota of the rarer problems above.
		problemKind = "not_verbatim"
	}
	problem := problemKind != ""
	pattern, kind := prefix+"[0-9]*.json", "sample"
	limit := modelWatchSamples
	if existing, _ := filepath.Glob(filepath.Join(modelWatchDir, pattern)); problem && len(existing) >= modelWatchSamples {
		pattern, kind, limit = prefix+"problem-[0-9]*.json", "problem", modelWatchProblemCap
		if problemKind == "not_verbatim" {
			pattern, kind = prefix+"problem-not_verbatim-*.json", "problem-not_verbatim"
		}
	}
	existing, _ := filepath.Glob(filepath.Join(modelWatchDir, pattern))
	if len(existing) >= limit {
		return
	}
	if used := modelWatchDirBytes(); used >= modelWatchDirCapBytes {
		log.Printf("⚠️ A270 sample skipped: %s is at %d bytes (cap %d)", modelWatchDir, used, modelWatchDirCapBytes)
		return
	}
	sample := map[string]interface{}{
		"at":                time.Now().UTC().Format(time.RFC3339),
		"tag":               c.tag,
		"client_model":      c.clientModel,
		"upstream_model":    c.upstreamModel,
		"status":            status,
		"json_ok":           jsonOK,
		"items":             items,
		"prompt_tokens":     pt,
		"completion_tokens": ct,
		"input":             c.input,
		"verbatim_checked":  vbChecked,
		"verbatim_found":    vbFound,
		"cards_shown":       vbShown,
		"problem":           problemKind,
		"framed":            c.framed,
		"split_added":       c.splitAdded,
		"finish_reason":     c.finishReason,
		"usage":             c.usage,
		"reply":             clampBytes(content, modelWatchReplyBytes),
	}
	if problemKind == "not_verbatim" {
		sample["verbatim_missing"] = modelWatchVerbatimMissing(modelWatchHighlightGroups(content), c.input)
	}
	b, _ := json.MarshalIndent(sample, "", "  ")
	stem := strconv.FormatInt(time.Now().UnixNano(), 10)
	if kind != "sample" {
		stem = kind + "-" + stem
	}
	name := filepath.Join(modelWatchDir, prefix+stem+".json")
	if used := modelWatchDirBytes(); used+int64(len(b)) > modelWatchDirCapBytes {
		log.Printf("⚠️ A270 sample skipped: %s would pass %d bytes", modelWatchDir, modelWatchDirCapBytes)
		return
	}
	if err := os.WriteFile(name, b, 0o644); err != nil {
		log.Printf("⚠️ model_watch sample: %v", err)
		return
	}
	log.Printf("🔎 A270 %s %d/%d: %s", kind, len(existing)+1, limit, name)
}

// ---- report -------------------------------------------------------------

type modelWatchStats struct {
	calls, fails, empty, jsonChecked, jsonBad, itemsN int
	vbCalls, vbChecked, vbFound, vbShown, vbZero      int // highlights: verbatim sentences, cards shown
	vbLong, vbShortZero, vbShort                      int // highlights: answers with input ≥ modelWatchHighlightsShort; short ones with / without cards
	items                                             float64
	cost, prompt, completion                          float64
}

func (s modelWatchStats) share(n int) float64 {
	if s.calls == 0 {
		return 0
	}
	return float64(n) / float64(s.calls)
}

func (s modelWatchStats) jsonBadShare() float64 {
	if s.jsonChecked == 0 {
		return 0
	}
	return float64(s.jsonBad) / float64(s.jsonChecked)
}

func (s modelWatchStats) avg(v float64, n int) float64 {
	if n == 0 {
		return 0
	}
	return v / float64(n)
}

type modelWatchRow struct {
	tag, client, upstream, status string
	jsonOK, items                 int
	vbChecked, vbFound, vbShown   int
	pt, ct, cached                int64
	before                        bool
}

func (s *modelWatchStats) add(r modelWatchRow) {
	s.calls++
	switch {
	case r.status == "empty":
		s.empty++
	case r.status != "ok":
		s.fails++
	}
	if r.jsonOK >= 0 {
		s.jsonChecked++
		if r.jsonOK == 0 {
			s.jsonBad++
		} else {
			s.items += float64(r.items)
			s.itemsN++
		}
	}
	if r.vbChecked >= 0 {
		s.vbCalls++
		s.vbChecked += r.vbChecked
		s.vbFound += r.vbFound
		s.vbShown += r.vbShown
		if r.pt < modelWatchHighlightsShort {
			// A short reading may honestly have nothing to highlight: the old
			// model returned empty lists on 5 of 93 inputs < 900 tokens and on
			// 0 of 472 at ≥ 900 (api_calls, 7 days before 28.11.2026).
			s.vbShort++
			if r.vbShown == 0 {
				s.vbShortZero++
			}
		} else {
			s.vbLong++
			if r.vbShown == 0 {
				s.vbZero++ // the app shows no highlight cards for this reading
			}
		}
	}
	if r.status == "ok" || r.status == "empty" {
		s.cost += financeTokenCostUSD(r.upstream, r.pt, r.ct, r.cached, false)
		s.prompt += float64(r.pt)
		s.completion += float64(r.ct)
	}
}

func (s modelWatchStats) okCalls() int { return s.calls - s.fails }

// modelWatchAlarms compares the replacement (after) with the old model
// (before) for one tag; returns human-readable alarm reasons.
// modelWatchVerbatimFell: the verbatim share went from base to now down by
// at least modelWatchVerbatimDrop (1e-9 absorbs float error at exactly 2 p.p.).
func modelWatchVerbatimFell(base, now float64) bool {
	return base-now >= modelWatchVerbatimDrop-1e-9
}

func modelWatchAlarms(before, after modelWatchStats) []string {
	var out []string
	if after.calls < modelWatchMinCalls {
		return nil
	}
	failLimit := func(prev float64) float64 {
		l := prev * modelWatchFailMultiple
		if l < modelWatchFailFloor {
			l = modelWatchFailFloor
		}
		return l
	}
	if a, b := after.share(after.fails), before.share(before.fails); a > failLimit(b) {
		out = append(out, fmt.Sprintf("ошибки API %.1f %% (было %.1f %%)", a*100, b*100))
	}
	if a, b := after.share(after.empty), before.share(before.empty); a > failLimit(b) {
		out = append(out, fmt.Sprintf("пустые ответы %.1f %% (было %.1f %%)", a*100, b*100))
	}
	if a, b := after.jsonBadShare(), before.jsonBadShare(); after.jsonChecked > 0 && a > failLimit(b) {
		out = append(out, fmt.Sprintf("неразобранный JSON %.1f %% (было %.1f %%)", a*100, b*100))
	}
	if before.itemsN >= modelWatchMinCalls && after.itemsN >= modelWatchMinCalls {
		bi, ai := before.avg(before.items, before.itemsN), after.avg(after.items, after.itemsN)
		if bi > 0 && (ai > bi*modelWatchRatioLimit || ai*modelWatchRatioLimit < bi) {
			out = append(out, fmt.Sprintf("элементов на ответ %.1f (было %.1f)", ai, bi))
		}
	}
	// Highlights: the app shows only sentences found verbatim. Alarm when the
	// replacement's verbatim share fell by modelWatchVerbatimDrop or more
	// against the old model's (coordinator 28.11 17:02, tolerance 01.12), judged from modelWatchMinVerbatim sentences on each side;
	// and when more readings end with no cards at all than before (2 % floor).
	if before.vbChecked >= modelWatchMinVerbatim && after.vbChecked >= modelWatchMinVerbatim {
		b, a := float64(before.vbFound)/float64(before.vbChecked), float64(after.vbFound)/float64(after.vbChecked)
		if modelWatchVerbatimFell(b, a) {
			out = append(out, fmt.Sprintf("дословных предложений highlights %.0f %% (было %.0f %%)", a*100, b*100))
		}
	}
	if after.vbLong >= modelWatchMinCalls {
		bz := 0.0
		if before.vbLong > 0 {
			bz = float64(before.vbZero) / float64(before.vbLong)
		}
		if az := float64(after.vbZero) / float64(after.vbLong); az > failLimit(bz) {
			out = append(out, fmt.Sprintf("highlights без единой карточки %.1f %% ответов (было %.1f %%)", az*100, bz*100))
		}
	}
	// Price is judged on the daily total across all watched call types
	// (modelWatchReport), not per type — coordinator 28.11 18:12: claim_audit
	// costs more per call while highlights costs less.
	return out
}

// modelWatchCallsPerDay: how many calls of this type the app makes a day,
// from api_calls over the 7 days before the switch (any model).
func modelWatchCallsPerDay(db *sql.DB, tag, switched string) (float64, error) {
	var n int
	err := db.QueryRow(`SELECT count(*) FROM api_calls WHERE (client_tag = ? OR (client_tag = '' AND call_type = ?))
		AND created_at >= datetime(?, '-7 days') AND created_at < ?`, tag, tag, switched, switched).Scan(&n)
	return float64(n) / 7, err
}

// modelWatchFrameLine: luna before vs after the server-side claim_audit
// frame (coordinator 28.11 18:28) on the two failures it targets — no claims
// on an input of modelWatchLongInput+ tokens, and an unparsable (cut) reply.
// Whole history of the replacement (model_watch_events keeps 14 days), not
// the report window. Empty until the first framed call.
func modelWatchFrameLine(db *sql.DB, client, upstream string) (string, error) {
	var cols int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('model_watch_events') WHERE name='framed'`).Scan(&cols); err != nil || cols == 0 {
		return "", err
	}
	var since sql.NullString
	if err := db.QueryRow(`SELECT min(created_at) FROM model_watch_events WHERE tag = 'claim_audit'
		AND client_model = ? AND upstream_model = ? AND framed = 1`, client, upstream).Scan(&since); err != nil || !since.Valid {
		return "", err
	}
	side := func(framed int) (longEmpty, long, cut, all int, err error) {
		err = db.QueryRow(`SELECT coalesce(sum(prompt_tokens >= ? AND json_ok = 1 AND items = 0), 0),
			coalesce(sum(prompt_tokens >= ?), 0), coalesce(sum(json_ok = 0), 0), count(*)
			FROM model_watch_events WHERE tag = 'claim_audit' AND client_model = ? AND upstream_model = ?
			AND status = 'ok' AND framed = ?`, modelWatchLongInput, modelWatchLongInput, client, upstream, framed).
			Scan(&longEmpty, &long, &cut, &all)
		return
	}
	bl, bn, bc, ba, err := side(0)
	if err != nil {
		return "", err
	}
	al, an, ac, aa, err := side(1)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("         починка claim_audit (рамка) с %s UTC — до/после на %s: 0 утверждений при входе ≥ %d — %d из %d / %d из %d; обрезан или не разобран — %d из %d / %d из %d\n",
		since.String, upstream, modelWatchLongInput, bl, bn, al, an, bc, ba, ac, aa), nil
}

// modelWatchAcceptedDay: the daily sum the owner accepted for the new models.
// The price alarm compares against it (+modelWatchAcceptedSlack) instead of
// the old model; the «до/после» line stays. Owner 28.11.2026 20:39 Berlin
// (relayed by the coordinator with the quote): the frame and the twins stay,
// +$0.011 a day over the old models accepted — the level is the report's
// daily sum at that moment (18:56 UTC report: $0.2318).
type modelWatchAccepted struct {
	usd  float64
	note string
}

var modelWatchAcceptedDay = modelWatchAccepted{
	usd:  0.2318,
	note: "владелец 28.11.2026 20:39 (Берлин): «я согласен с рекомендациями оставить как есть» (рамка и двойники claim_audit)",
}

const modelWatchAcceptedSlack = 0.10

// modelWatchSplitLines: before/after claim_audit_split.go (coordinator 28.11
// 19:43) — the share of signs the app would not check, and what the guard
// then did on answers that had a claim audit: found, free strip_first, paid
// grounding_fix (per claim_audit call; base 4o-mini 7 days: 5.2 % of audited
// answers got a grounding_fix). Before = 7 days before the first split call.
func modelWatchSplitLines(db *sql.DB) (string, error) {
	var cols int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('model_watch_events') WHERE name='split'`).Scan(&cols); err != nil || cols == 0 {
		return "", err
	}
	var at sql.NullString
	if err := db.QueryRow(`SELECT min(created_at) FROM model_watch_events WHERE tag = 'claim_audit' AND split = 1`).Scan(&at); err != nil || !at.Valid {
		return "", err
	}
	cover := func(split int) (total, unchecked int, err error) {
		err = db.QueryRow(`SELECT coalesce(sum(signs_total), 0), coalesce(sum(signs_unchecked), 0) FROM model_watch_events
			WHERE tag = 'claim_audit' AND status = 'ok' AND split = ?`, split).Scan(&total, &unchecked)
		return
	}
	bt, bu, err := cover(0)
	if err != nil {
		return "", err
	}
	atot, au, err := cover(1)
	if err != nil {
		return "", err
	}
	guard := func(where string, args ...interface{}) (audits, found, strip, fix int, err error) {
		q := `WITH ca AS (SELECT DISTINCT answer_id FROM api_calls WHERE call_type = 'claim_audit' AND answer_id <> '' AND ` + where + `)
			SELECT (SELECT count(*) FROM ca),
			(SELECT count(*) FROM ai_guard_events WHERE kind = 'claim_audit_found' AND answer_id IN ca),
			(SELECT count(*) FROM ai_guard_events WHERE kind = 'grounding_strip_first' AND answer_id IN ca),
			(SELECT count(DISTINCT answer_id) FROM api_calls WHERE call_type = 'grounding_fix' AND answer_id IN ca)`
		err = db.QueryRow(q, args...).Scan(&audits, &found, &strip, &fix)
		return
	}
	ba, bf, bs, bx, err := guard("created_at >= datetime(?, '-7 days') AND created_at < ?", at.String, at.String)
	if err != nil {
		return "", err
	}
	aa, af, as, ax, err := guard("created_at >= ?", at.String)
	if err != nil {
		return "", err
	}
	pct := func(n, d int) float64 { return 100 * float64(n) / float64(max(d, 1)) }
	before := fmt.Sprintf("до %d из %d (%.1f %%)", bu, bt, pct(bu, bt))
	if bt == 0 {
		// signs_total is recorded only since this change: no «до» to show
		before = "до — не считалось (замер на 9 образцах до правки: 30 из 94 без проверки)"
	}
	return fmt.Sprintf("         правка «двойники знаков» с %s UTC — знаков без проверки: %s, после %d из %d (%.1f %%)\n"+
		"         на ответ с claim_audit: found %.2f / strip_first %.2f / с grounding_fix %.1f %% (до, %d ответов) → %.2f / %.2f / %.1f %% (после, %d)\n",
		at.String, before, au, atot, pct(au, atot),
		float64(bf)/float64(max(ba, 1)), float64(bs)/float64(max(ba, 1)), pct(bx, ba), ba,
		float64(af)/float64(max(aa, 1)), float64(as)/float64(max(aa, 1)), pct(ax, aa), aa), nil
}

// modelWatchFixAt: the first claim_audit call sent with the server-side
// frame; ok=false before the fix (or on a table without the column).
func modelWatchFixAt(db *sql.DB) (string, bool, error) {
	var cols int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('model_watch_events') WHERE name='framed'`).Scan(&cols); err != nil || cols == 0 {
		return "", false, err
	}
	var at sql.NullString
	err := db.QueryRow(`SELECT min(created_at) FROM model_watch_events WHERE tag = 'claim_audit' AND framed = 1`).Scan(&at)
	return at.String, at.Valid, err
}

// modelWatchSwitchedAt: the first call of the replacement for this type.
func modelWatchSwitchedAt(db *sql.DB, tag, client, upstream string) (string, bool, error) {
	var sw sql.NullString
	err := db.QueryRow(`SELECT min(created_at) FROM model_watch_events WHERE tag = ?
		AND client_model = ? AND upstream_model = ?`, tag, client, upstream).Scan(&sw)
	return sw.String, sw.Valid, err
}

// modelWatchZeroClaimsLine: claim_audit replies with no claims at all (the
// guard then checks nothing) — completion under 20 tokens in api_calls, the
// old model 7 days before the switch vs the replacement in the window after
// it (coordinator 28.11 18:12). Shown without an alarm.
//
// The alarm (coordinator 28.11 18:20): no claims on an input of at least
// modelWatchLongInput prompt tokens — a long reading always states
// placements, so an empty list there means the guard checked nothing (4o-mini:
// 0 of 388 such answers before the switch). Alarm when the share of empty
// replies among long inputs passes the usual fail limit of the old share.
const modelWatchLongInput = 2000

// modelWatchZeroAck: empty claim_audit replies (api_calls.id) already
// analysed by hand — they stay in the denominator but no longer count toward
// the alarm, so the alarm (and the owner's expectation check) fires again
// only on a NEW case (coordinator 30.11.2026 09:20, owner «Да ок»: keep
// collecting cases). Add an id here only with its analysis.
var modelWatchZeroAck = map[int64]string{
	1232945: "30.11 01:02 UTC, zh planet reading, a real miss (model_watch_events 336); probe repeat 08:05 UTC returned claims",
	1237393: "30.11 07:59 UTC, ar transactional-analysis text without any planet/house — an empty list is correct (model_watch_events 423)",
}

// modelWatchZeroAckSQL: the «AND id NOT IN (…)» guard for [modelWatchZeroAck].
func modelWatchZeroAckSQL() string {
	if len(modelWatchZeroAck) == 0 {
		return ""
	}
	ids := make([]string, 0, len(modelWatchZeroAck))
	for id := range modelWatchZeroAck {
		ids = append(ids, strconv.FormatInt(id, 10))
	}
	sort.Strings(ids)
	return " AND id NOT IN (" + strings.Join(ids, ",") + ")"
}

func modelWatchZeroClaimsLine(db *sql.DB, client, upstream string, hours int) (string, string, error) {
	sw, ok, err := modelWatchSwitchedAt(db, "claim_audit", client, upstream)
	if err != nil || !ok {
		return "", "", err
	}
	count := func(model, where string, args ...interface{}) (tiny, all, longTiny, long int, err error) {
		ack := modelWatchZeroAckSQL()
		q := `SELECT coalesce(sum(completion_tokens < 20` + ack + `), 0), count(*),
			coalesce(sum(completion_tokens < 20 AND prompt_tokens >= ?` + ack + `), 0), coalesce(sum(prompt_tokens >= ?), 0)
			FROM api_calls WHERE call_type = 'claim_audit' AND model = ? AND ` + where
		err = db.QueryRow(q, append([]interface{}{modelWatchLongInput, modelWatchLongInput, model}, args...)...).
			Scan(&tiny, &all, &longTiny, &long)
		return
	}
	bt, ba, blt, bl, err := count(client, "created_at >= datetime(?, '-7 days') AND created_at < ?", sw, sw)
	if err != nil {
		return "", "", err
	}
	from, after := sw, "после"
	if fixAt, fixed, err := modelWatchFixAt(db); err != nil {
		return "", "", err
	} else if fixed && fixAt > from {
		from, after = fixAt, "после починки"
	}
	at, aa, alt, al, err := count(upstream, fmt.Sprintf("created_at >= ? AND created_at >= datetime('now', '-%d hours')", hours), from)
	if err != nil {
		return "", "", err
	}
	pct := func(t, a int) float64 { return 100 * float64(t) / float64(max(a, 1)) }
	line := fmt.Sprintf("         ответов с 0 утверждений (короче 20 токенов): до %d из %d (%.1f %%), %s %d из %d (%.1f %%)\n"+
		"         из них при входе ≥ %d токенов: до %d из %d (%.1f %%), %s %d из %d (%.1f %%)\n",
		bt, ba, pct(bt, ba), after, at, aa, pct(at, aa),
		modelWatchLongInput, blt, bl, pct(blt, bl), after, alt, al, pct(alt, al))
	if len(modelWatchZeroAck) > 0 {
		line += fmt.Sprintf("         разобраны вручную и не в счёт: %d (modelWatchZeroAck)\n", len(modelWatchZeroAck))
	}
	limit := pct(blt, bl) * modelWatchFailMultiple
	if limit < modelWatchFailFloor*100 {
		limit = modelWatchFailFloor * 100
	}
	alarm := ""
	if alt > 0 && pct(alt, al) > limit {
		alarm = fmt.Sprintf("claim_audit вернул 0 утверждений при входе ≥ %d токенов: %d из %d (%.1f %%), было %d из %d (%.1f %%) — гард ничего не проверил",
			modelWatchLongInput, alt, al, pct(alt, al), blt, bl, pct(blt, bl))
	}
	return line, alarm, nil
}

// modelWatchFirstDay: the replacement's stats over its first 24 h for this
// (tag, client model). ok=false while that day still overlaps the report's
// window (the comparison would be the data against itself).
func modelWatchFirstDay(db *sql.DB, tag, client, upstream string, hours int) (modelWatchStats, bool, error) {
	var st modelWatchStats
	var ready int
	err := db.QueryRow(`SELECT datetime(min(created_at), '+1 day') <= datetime('now', ?)
		FROM model_watch_events WHERE tag = ? AND client_model = ? AND upstream_model = ?`,
		fmt.Sprintf("-%d hours", hours), tag, client, upstream).Scan(&ready)
	if err != nil || ready != 1 {
		return st, false, nil
	}
	rows, err := db.Query(`SELECT vb_checked, vb_found, vb_shown FROM model_watch_events
		WHERE tag = ? AND client_model = ? AND upstream_model = ? AND vb_checked >= 0
		AND created_at < (SELECT datetime(min(created_at), '+1 day') FROM model_watch_events
		                  WHERE tag = ? AND client_model = ? AND upstream_model = ?)`,
		tag, client, upstream, tag, client, upstream)
	if err != nil {
		return st, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var c, f, sh int
		if err := rows.Scan(&c, &f, &sh); err != nil {
			return st, false, err
		}
		st.vbCalls++
		st.vbChecked += c
		st.vbFound += f
		st.vbShown += sh
	}
	return st, true, rows.Err()
}

// modelWatchGroundingLine: paid grounding_fix rounds per claim_audit call
// (api_calls) — 7 days before the first replacement call vs the report window
// after it (coordinator 28.11 17:19: more claims may mean more paid fixes).
// grounding_fix rows carry no link to the audit that caused them, so this is
// a ratio of counts, shown without an alarm.
func modelWatchGroundingLine(db *sql.DB, client, upstream string, hours int) (string, error) {
	var sw sql.NullString
	if err := db.QueryRow(`SELECT min(created_at) FROM model_watch_events WHERE tag = 'claim_audit'
		AND client_model = ? AND upstream_model = ?`, client, upstream).Scan(&sw); err != nil || !sw.Valid {
		return "", err
	}
	count := func(ct, where string, args ...interface{}) (int, error) {
		var n int
		err := db.QueryRow(`SELECT count(*) FROM api_calls WHERE call_type = ? AND `+where,
			append([]interface{}{ct}, args...)...).Scan(&n)
		return n, err
	}
	beforeW := "created_at >= datetime(?, '-7 days') AND created_at < ?"
	afterW := fmt.Sprintf("created_at >= ? AND created_at >= datetime('now', '-%d hours')", hours)
	bf, err := count("grounding_fix", beforeW, sw.String, sw.String)
	if err != nil {
		return "", err
	}
	ba, err := count("claim_audit", beforeW, sw.String, sw.String)
	if err != nil {
		return "", err
	}
	af, err := count("grounding_fix", afterW, sw.String)
	if err != nil {
		return "", err
	}
	aa, err := count("claim_audit", afterW, sw.String)
	if err != nil {
		return "", err
	}
	ratio := func(f, a int) string {
		if a == 0 {
			return "—"
		}
		return fmt.Sprintf("%.2f", float64(f)/float64(a))
	}
	return fmt.Sprintf("         grounding_fix на один claim_audit: до %s (%d/%d за 7 дней), после %s (%d/%d)\n",
		ratio(bf, ba), bf, ba, ratio(af, aa), af, aa), nil
}

// runModelWatchCLI: astrolog_api a270-watch [hours]. "after" = calls served
// by a replacement model in the last [hours] (default 24); "before" = calls
// served by the old model itself in the last 7 days, from model_watch_events
// plus, for price and tokens, api_calls (it holds the whole week).
func runModelWatchCLI(args []string) {
	hours := 24
	if len(args) > 0 {
		if h, err := strconv.Atoi(args[0]); err == nil && h > 0 {
			hours = h
		}
	}
	db, err := sql.Open("sqlite", "file:"+getEnv("ANALYTICS_DB_PATH", "./analytics.db")+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		fmt.Printf("open: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()
	text, alarm, err := modelWatchReport(db, hours)
	if err != nil {
		fmt.Printf("report: %v\n", err)
		os.Exit(1)
	}
	fmt.Print(text)
	if alarm {
		os.Exit(3)
	}
}

func modelWatchReport(db *sql.DB, hours int) (string, bool, error) {
	var tables int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='model_watch_events'`).Scan(&tables); err != nil {
		return "", false, err
	}
	if tables == 0 {
		return "A270 сторож моделей: вызовов старых моделей ещё не было\nтревог нет\n", false, nil
	}
	var vbCols int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('model_watch_events') WHERE name='vb_checked'`).Scan(&vbCols); err != nil {
		return "", false, err
	}
	vbSelect := "-1, 0, 0"
	if vbCols > 0 {
		vbSelect = "vb_checked, vb_found, vb_shown"
	}
	// Since the server-side claim_audit fix (claim_audit_frame.go) the
	// replacement's «после» side counts only framed calls (coordinator 28.11
	// 19:42) — the pre-fix record stays visible in modelWatchFrameLine.
	framedSelect, fixed := "0", false
	if _, ok, err := modelWatchFixAt(db); err != nil {
		return "", false, err
	} else if ok {
		framedSelect, fixed = "framed", true
	}
	rows, err := db.Query(`SELECT tag, client_model, upstream_model, status, json_ok, items, `+vbSelect+`,
		prompt_tokens, completion_tokens, cached_tokens, `+framedSelect+`,
		created_at >= datetime('now', ?) AS recent
		FROM model_watch_events WHERE created_at >= datetime('now', '-7 days')`, fmt.Sprintf("-%d hours", hours))
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	type key struct{ tag, client string }
	before, after := map[key]*modelWatchStats{}, map[key]*modelWatchStats{}
	upstreams := map[key]string{}
	for rows.Next() {
		var r modelWatchRow
		var recent, framed int
		if err := rows.Scan(&r.tag, &r.client, &r.upstream, &r.status, &r.jsonOK, &r.items, &r.vbChecked, &r.vbFound, &r.vbShown,
			&r.pt, &r.ct, &r.cached, &framed, &recent); err != nil {
			return "", false, err
		}
		if !modelWatchTags[r.tag] {
			continue // rows written before the scope fix (main answer)
		}
		k := key{r.tag, r.client}
		if r.upstream == r.client {
			if before[k] == nil {
				before[k] = &modelWatchStats{}
			}
			before[k].add(r)
		} else if recent == 1 {
			if fixed && r.tag == "claim_audit" && framed == 0 {
				continue // before the fix: shown in the «починка … до/после» line
			}
			if after[k] == nil {
				after[k] = &modelWatchStats{}
			}
			after[k].add(r)
			upstreams[k] = r.upstream
		}
	}
	if err := rows.Err(); err != nil {
		return "", false, err
	}
	// api_calls baseline for price/tokens: the old model's own rows, 7 days.
	for k := range after {
		if before[k] == nil {
			before[k] = &modelWatchStats{}
		}
		if before[k].okCalls() >= modelWatchMinCalls {
			continue
		}
		var n int
		var pt, ct, cached sql.NullInt64
		err := db.QueryRow(`SELECT count(*), sum(prompt_tokens), sum(completion_tokens), sum(cached_tokens)
			FROM api_calls WHERE model = ? AND created_at >= datetime('now', '-7 days')
			AND (client_tag = ? OR (client_tag = '' AND call_type = ?))`, k.client, k.tag, k.tag).
			Scan(&n, &pt, &ct, &cached)
		if err != nil || n == 0 {
			continue
		}
		b := before[k]
		b.cost = financeTokenCostUSD(k.client, pt.Int64, ct.Int64, cached.Int64, false)
		b.prompt, b.completion = float64(pt.Int64), float64(ct.Int64)
		b.calls, b.fails, b.empty = n, 0, 0 // api_calls holds successes only
	}
	keys := make([]key, 0, len(before)+len(after))
	seen := map[key]bool{}
	for k := range before {
		keys, seen[k] = append(keys, k), true
	}
	for k := range after {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].tag != keys[j].tag {
			return keys[i].tag < keys[j].tag
		}
		return keys[i].client < keys[j].client
	})
	var sb strings.Builder
	fmt.Fprintf(&sb, "A270 сторож моделей: «после» = последние %d ч на новой модели, «до» = старая модель за 7 дней\n", hours)
	if ol, err := modelWatchOffLine(db, hours); err != nil {
		return "", false, err
	} else {
		sb.WriteString(ol)
	}
	if sl, err := modelWatchShadowLine(db, hours); err != nil {
		return "", false, err
	} else {
		sb.WriteString(sl)
	}
	alarm := false
	var dayBefore, dayAfter float64 // $ a day at the app's own volume, all watched types
	dayTypes, dayThin := 0, false
	line := func(name string, s modelWatchStats) {
		fmt.Fprintf(&sb, "  %-6s вызовов %d, ошибок %d, пустых %d, JSON не разобран %d/%d, элементов на ответ %.1f, токены %.0f→%.0f, цена вызова $%.5f\n",
			name, s.calls, s.fails, s.empty, s.jsonBad, s.jsonChecked, s.avg(s.items, s.itemsN),
			s.avg(s.prompt, s.okCalls()), s.avg(s.completion, s.okCalls()), s.avg(s.cost, s.okCalls()))
		if s.vbCalls > 0 {
			fmt.Fprintf(&sb, "         дословно в тексте %d из %d предложений (%.0f %%), показано карточек %.1f на ответ, без единой карточки %d из %d ответов (вход ≥ %d токенов); короткие (< %d): без карточек %d из %d — в тревогу не идут\n",
				s.vbFound, s.vbChecked, 100*float64(s.vbFound)/float64(max(s.vbChecked, 1)),
				float64(s.vbShown)/float64(s.vbCalls), s.vbZero, s.vbLong, modelWatchHighlightsShort,
				modelWatchHighlightsShort, s.vbShortZero, s.vbShort)
		}
	}
	for _, k := range keys {
		b, a := before[k], after[k]
		if b == nil {
			b = &modelWatchStats{}
		}
		up := upstreams[k]
		if up == "" {
			up = "(ещё не переведён)"
		}
		fmt.Fprintf(&sb, "%s [%s → %s]\n", k.tag, k.client, up)
		line("до", *b)
		if a == nil {
			fmt.Fprintf(&sb, "  после: вызовов нет\n")
			continue
		}
		line("после", *a)
		if k.tag == "claim_audit" {
			if gl, err := modelWatchGroundingLine(db, k.client, upstreams[k], hours); err != nil {
				return "", false, err
			} else if gl != "" {
				sb.WriteString(gl)
			}
			if sl, err := modelWatchSplitLines(db); err != nil {
				return "", false, err
			} else {
				sb.WriteString(sl)
			}
			if fl, err := modelWatchFrameLine(db, k.client, upstreams[k]); err != nil {
				return "", false, err
			} else {
				sb.WriteString(fl)
			}
			if zl, za, err := modelWatchZeroClaimsLine(db, k.client, upstreams[k], hours); err != nil {
				return "", false, err
			} else {
				sb.WriteString(zl)
				if za != "" {
					alarm = true
					fmt.Fprintf(&sb, "ТРЕВОГА A270 %s: %s\n", k.tag, za)
				}
			}
		}
		if b.okCalls() > 0 && a.okCalls() > 0 {
			sw, ok, err := modelWatchSwitchedAt(db, k.tag, k.client, upstreams[k])
			if err != nil {
				return "", false, err
			}
			if ok {
				perDay, err := modelWatchCallsPerDay(db, k.tag, sw)
				if err != nil {
					return "", false, err
				}
				dayBefore += b.avg(b.cost, b.okCalls()) * perDay
				dayAfter += a.avg(a.cost, a.okCalls()) * perDay
				dayTypes++
				if a.calls < modelWatchMinCalls {
					dayThin = true
				}
			}
		}
		if a.calls < modelWatchMinCalls {
			fmt.Fprintf(&sb, "  мало данных (< %d вызовов) — пороги не применяются\n", modelWatchMinCalls)
		}
		for _, why := range modelWatchAlarms(*b, *a) {
			alarm = true
			fmt.Fprintf(&sb, "ТРЕВОГА A270 %s: %s\n", k.tag, why)
		}
		// No old-model verbatim baseline exists (coordinator 28.11 17:05:
		// highlights are not switched back to get one) → compare the last
		// [hours] with the replacement's own FIRST day, once they no longer
		// overlap.
		if b.vbChecked < modelWatchMinVerbatim && a.vbChecked >= modelWatchMinVerbatim {
			first, ok, err := modelWatchFirstDay(db, k.tag, k.client, upstreams[k], hours)
			if err != nil {
				return "", false, err
			}
			if !ok {
				fmt.Fprintf(&sb, "  дословность: базы старой модели нет, база первых суток новой модели ещё не готова\n")
			} else if first.vbChecked >= modelWatchMinVerbatim {
				fb := float64(first.vbFound) / float64(first.vbChecked)
				fa := float64(a.vbFound) / float64(a.vbChecked)
				fmt.Fprintf(&sb, "  дословность против первых суток новой модели: %.0f %% (первые сутки %.0f %%)\n", fa*100, fb*100)
				if modelWatchVerbatimFell(fb, fa) {
					alarm = true
					fmt.Fprintf(&sb, "ТРЕВОГА A270 %s: дословных предложений highlights %.0f %% (первые сутки новой модели %.0f %%)\n", k.tag, fa*100, fb*100)
				}
			}
		}
	}
	if dayTypes > 0 {
		// Price alarm only on the total (coordinator 28.11 18:12); per-call
		// prices above stay for reference.
		fmt.Fprintf(&sb, "сумма в сутки по %d типам (цена вызова × вызовов в сутки за 7 дней): до $%.4f, после $%.4f\n",
			dayTypes, dayBefore, dayAfter)
		acc := modelWatchAcceptedDay
		if acc.usd > 0 {
			fmt.Fprintf(&sb, "  принятый уровень: $%.4f в сутки — %s; тревога — выше $%.4f (+%.0f %%)\n",
				acc.usd, acc.note, acc.usd*(1+modelWatchAcceptedSlack), modelWatchAcceptedSlack*100)
		}
		if dayThin {
			fmt.Fprintf(&sb, "  мало данных по одному из типов — порог суммы не применяется\n")
		} else if acc.usd > 0 {
			if dayAfter > acc.usd*(1+modelWatchAcceptedSlack) {
				alarm = true
				fmt.Fprintf(&sb, "ТРЕВОГА A270 цена: сумма в сутки $%.4f — выше принятого владельцем уровня $%.4f больше чем на %.0f %% (старая модель $%.4f)\n",
					dayAfter, acc.usd, modelWatchAcceptedSlack*100, dayBefore)
			}
		} else if dayAfter > dayBefore {
			alarm = true
			fmt.Fprintf(&sb, "ТРЕВОГА A270 цена: сумма в сутки $%.4f (было $%.4f)\n", dayAfter, dayBefore)
		}
	}
	if !alarm {
		fmt.Fprintf(&sb, "тревог нет\n")
	}
	return sb.String(), alarm, nil
}
