package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// A117 замер 11: the claim extractor's raw reply lands in
// ai_guard_corpus.extractor_answer, capped at 8000 bytes on a rune boundary.

func postCorpus(t *testing.T, payload map[string]string) {
	t.Helper()
	b, _ := json.Marshal(payload)
	r := httptest.NewRequest(http.MethodPost, "/api/ai/guard/corpus", strings.NewReader(string(b)))
	r = r.WithContext(context.WithValue(r.Context(), "claims", &JWTClaims{DeviceID: "dev1"}))
	w := httptest.NewRecorder()
	guardCorpusReport(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
}

func resetCorpusTable(t *testing.T) {
	setupAnswerIDTestDB(t)
	corpusTableOnce, corpusTableErr = sync.Once{}, nil
	t.Cleanup(func() { corpusTableOnce, corpusTableErr = sync.Once{}, nil })
}

func TestExtractorAnswerReachesCorpusRow(t *testing.T) {
	resetCorpusTable(t)
	postCorpus(t, map[string]string{"feature": "horoscope", "raw_answer": "a", "shipped_answer": "b",
		"answer_id": "x1", "extractor_answer": `{"claims":[]}`})
	if got := waitForString(t, `SELECT extractor_answer FROM ai_guard_corpus WHERE answer_id='x1'`); got != `{"claims":[]}` {
		t.Fatalf("extractor_answer = %q", got)
	}
}

func TestExtractorAnswerMissingFromOldClientIsEmpty(t *testing.T) {
	resetCorpusTable(t)
	postCorpus(t, map[string]string{"feature": "horoscope", "raw_answer": "a", "shipped_answer": "b", "answer_id": "x2"})
	if got := waitForString(t, `SELECT '['||extractor_answer||']' FROM ai_guard_corpus WHERE answer_id='x2'`); got != "[]" {
		t.Fatalf("extractor_answer = %q", got)
	}
}

func TestExtractorAnswerCappedOnRuneBoundary(t *testing.T) {
	resetCorpusTable(t)
	long := strings.Repeat("宫", maxExtractorAnswerBytes/3+50) // 3-byte runes, 8000 % 3 != 0
	postCorpus(t, map[string]string{"feature": "horoscope", "raw_answer": "a", "shipped_answer": "b",
		"answer_id": "x3", "extractor_answer": long})
	got := waitForString(t, `SELECT extractor_answer FROM ai_guard_corpus WHERE answer_id='x3'`)
	if len(got) > maxExtractorAnswerBytes || !utf8.ValidString(got) || !strings.HasSuffix(got, "宫") {
		t.Fatalf("capped value: %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
}

func TestExtractorAnswerMigrationIsIdempotent(t *testing.T) {
	resetCorpusTable(t)
	if err := ensureCorpusTable(); err != nil {
		t.Fatal(err)
	}
	addExtractorAnswerColumn() // second run: duplicate column, ignored
	var n int
	if err := analyticsDB.QueryRow(`SELECT count(*) FROM pragma_table_info('ai_guard_corpus') WHERE name='extractor_answer'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("extractor_answer columns = %d (%v)", n, err)
	}
}

func TestExtractorAnswerInAdminExport(t *testing.T) {
	resetCorpusTable(t)
	postCorpus(t, map[string]string{"feature": "horoscope", "raw_answer": "a", "shipped_answer": "b",
		"answer_id": "x4", "extractor_answer": "EXTRACT"})
	waitForString(t, `SELECT extractor_answer FROM ai_guard_corpus WHERE answer_id='x4'`)
	old := ADMIN_EMAILS
	ADMIN_EMAILS = []string{"admin@test.local"}
	t.Cleanup(func() { ADMIN_EMAILS = old })
	r := httptest.NewRequest(http.MethodGet, "/api/admin/guard-corpus?admin_email=admin@test.local", nil)
	w := httptest.NewRecorder()
	adminGetGuardCorpus(w, r)
	var resp struct {
		Cases []map[string]interface{} `json:"cases"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil || len(resp.Cases) != 1 {
		t.Fatalf("export: %v, %d cases", err, len(resp.Cases))
	}
	if got := resp.Cases[0]["extractor_answer"]; got != "EXTRACT" {
		t.Fatalf("export extractor_answer = %v", got)
	}
}
