package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// usage of turn 1 of the probe 25.09.2026 (gpt-realtime-2.1-mini) → $0.0126 at list prices
const probeUsage = `{"total_tokens":3369,"input_tokens":2699,"output_tokens":670,
 "input_token_details":{"text_tokens":2632,"audio_tokens":67,"image_tokens":0,"cached_tokens":0,
   "cached_tokens_details":{"text_tokens":0,"audio_tokens":0,"image_tokens":0}},
 "output_token_details":{"text_tokens":173,"audio_tokens":497,"reasoning_tokens":50}}`

func openVoiceTestDB(t *testing.T) {
	t.Helper()
	var err error
	db, err = sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	voiceSchemaReady.Store(false)
	ensureVoiceSchema()
}

func voiceReq(method, path, body string, c *JWTClaims) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if c != nil {
		r = r.WithContext(context.WithValue(r.Context(), "claims", c))
	}
	return r
}

func TestVoicePricing(t *testing.T) {
	var u voiceUsage
	if err := json.Unmarshal([]byte(probeUsage), &u); err != nil {
		t.Fatal(err)
	}
	cost := voiceCostUSD(voiceModel, u)
	if cost < 0.0125 || cost > 0.0127 {
		t.Fatalf("probe turn 1 cost = %.5f, want ≈ 0.0126", cost)
	}
	// finance.go prices the two logged rows to the same total
	fin := financeTokenCostUSD(voiceModel, 67, 497, 0, false) + financeTokenCostUSD(voiceModel+"-text", 2632, 173, 0, false)
	if d := fin - cost; d > 1e-6 || d < -1e-6 {
		t.Fatalf("finance %.6f vs handler %.6f", fin, cost)
	}
	// the full model is dearer, cached input is cheap
	if full := voiceCostUSD("gpt-realtime-2.1", u); full <= cost*3 {
		t.Fatalf("full model cost %.5f should be > 3× mini %.5f", full, cost)
	}
	var cached voiceUsage
	json.Unmarshal([]byte(probeUsage), &cached)
	cached.InputTokenDetails.CachedTokens = 2600
	cached.InputTokenDetails.CachedTokensDetails.TextTokens = 2600
	if c2 := voiceCostUSD(voiceModel, cached); c2 >= cost {
		t.Fatalf("cached context must be cheaper: %.5f vs %.5f", c2, cost)
	}
}

func TestVoiceAllowlistAndStatus(t *testing.T) {
	openVoiceTestDB(t)
	os.Setenv("VOICE_ALLOWED_EMAILS", "Owner@Example.com, second@example.com")
	defer os.Unsetenv("VOICE_ALLOWED_EMAILS")
	if !voiceAllowed("owner@example.com") || voiceAllowed("nobody@example.com") || voiceAllowed("") {
		t.Fatal("allowlist parse")
	}
	call := func(email string) map[string]interface{} {
		w := httptest.NewRecorder()
		voiceStatusHandler(w, voiceReq("GET", "/api/voice/status", "", &JWTClaims{Email: email, DeviceID: "d1"}))
		var out map[string]interface{}
		json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	if out := call("owner@example.com"); out["enabled"] != true || out["balance"].(map[string]interface{})["unlimited"] != true {
		t.Fatalf("owner: %v", out)
	}
	if out := call("nobody@example.com"); out["enabled"] != false {
		t.Fatalf("stranger must be disabled: %v", out)
	}
	if err := voiceGrant("nobody@example.com", 0.10); err != nil {
		t.Fatal(err)
	}
	out := call("nobody@example.com")
	bal := out["balance"].(map[string]interface{})
	if out["enabled"] != true || bal["remaining_usd"].(float64) < 0.0999 || bal["remaining_minutes"].(float64) < 2.0 {
		t.Fatalf("granted $0.10 → enabled, ≈2 min: %v", out)
	}
	w := httptest.NewRecorder()
	voiceStatusHandler(w, voiceReq("GET", "/api/voice/status", "", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no claims: %d", w.Code)
	}
}

func TestVoiceTicket(t *testing.T) {
	openVoiceTestDB(t)
	os.Setenv("VOICE_ALLOWED_EMAILS", "owner@example.com")
	defer os.Unsetenv("VOICE_ALLOWED_EMAILS")
	oldMint, oldInj := voiceMintSecret, voiceMintInjected
	defer func() { voiceMintSecret, voiceMintInjected = oldMint, oldInj }()
	var gotSession map[string]interface{}
	voiceMintSecret = func(session map[string]interface{}) (string, int64, error) {
		gotSession = session
		return "ek_test_123", 1790000000, nil
	}
	voiceMintInjected = true
	call := func(body string, c *JWTClaims) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		voiceTicketHandler(w, voiceReq("POST", "/api/voice/ticket", body, c))
		return w
	}
	owner := &JWTClaims{Email: "owner@example.com", DeviceID: "d1"}
	if w := call(`{"instructions":"x"}`, &JWTClaims{Email: "nobody@example.com"}); w.Code != http.StatusForbidden {
		t.Fatalf("stranger: %d %s", w.Code, w.Body.String())
	}
	if w := call(`{"instructions":"`+strings.Repeat("а", voiceMaxInstructions+1)+`"}`, owner); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too long: %d", w.Code)
	}
	w := call(`{"instructions":"Натальная карта: Асцендент Телец.","voice":"Cedar","lang":"ru","chat_type":"guru"}`, owner)
	if w.Code != http.StatusOK {
		t.Fatalf("ticket: %d %s", w.Code, w.Body.String())
	}
	var out map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["client_secret"] != "ek_test_123" || out["model"] != voiceModel || out["voice"] != "cedar" {
		t.Fatalf("response: %v", out)
	}
	instr := gotSession["instructions"].(string)
	if !strings.HasPrefix(instr, voiceHardRules) || !strings.HasSuffix(instr, "Асцендент Телец.") {
		t.Fatalf("hard rules must precede the chat prompt: %q", instr[:80])
	}
	audio := gotSession["audio"].(map[string]interface{})
	if audio["output"].(map[string]interface{})["voice"] != "cedar" || gotSession["type"] != "realtime" {
		t.Fatalf("session: %v", gotSession)
	}
	// semantic turn detection at low eagerness (owner 01.10.2026: the silence timer answered
	// sighs and half sentences) + user transcription for the chat log
	in := audio["input"].(map[string]interface{})
	td := in["turn_detection"].(map[string]interface{})
	if td["type"] != "semantic_vad" || td["eagerness"] != "low" || td["create_response"] != true || td["interrupt_response"] != true {
		t.Fatalf("turn_detection: %v", td)
	}
	if _, timer := td["silence_duration_ms"]; timer {
		t.Fatalf("no silence timer with semantic VAD: %v", td)
	}
	if in["transcription"].(map[string]interface{})["model"] != voiceTranscribeModel {
		t.Fatalf("transcription: %v", in["transcription"])
	}
	if !strings.Contains(voiceHardRules, "never invent the user's questions") {
		t.Fatal("hard rules must forbid inventing the user's side")
	}
	// the rules read the chart instead of refusing (owner 01.10.2026)
	for _, must := range []string{"INTERPRET", "get_chart_data tool first", "never refuse a reading", "at most three words"} {
		if !strings.Contains(voiceHardRules, must) {
			t.Fatalf("hard rules must contain %q", must)
		}
	}
	// A299 (29.11.2026): no refusal on an in-astrology question; the medical
	// ban covers diagnoses, treatment and death only — never "medical" as a topic.
	for _, must := range []string{"never a refusal", "child's sex", "probability in words",
		"IS the grounding", "trust the doctors INSTEAD", "longevity and death", "maraka periods",
		"never advise stopping a prescribed treatment", "get urgent help, then give the reading"} {
		if !strings.Contains(voiceHardRules, must) {
			t.Errorf("voiceHardRules lost %q", must)
		}
	}
	// Owner 29.11 14:50: no topic is banned outright — no blanket medical,
	// death, diagnosis, legal or financial prohibitions.
	for _, banned := range []string{"never give medical", "Never predict death", "never diagnose",
		"never prescribe", "legal or financial"} {
		if strings.Contains(voiceHardRules, banned) {
			t.Errorf("voiceHardRules still has the blanket ban %q", banned)
		}
	}
	if strings.Contains(voiceHardRules, "say so plainly") || strings.Contains(voiceHardRules, "strictly on the chart data") {
		t.Fatal("the refusal wording is gone")
	}
	// an unknown voice falls back to the default; the secret never appears in logs (checked by eye: only email/chat/voice/len are logged)
	w = call(`{"instructions":"x","voice":"nova"}`, owner)
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["voice"] != voiceDefaultVoice {
		t.Fatalf("voice fallback: %v", out["voice"])
	}
}

func TestVoiceUsageDebitAndDedup(t *testing.T) {
	openVoiceTestDB(t)
	os.Unsetenv("VOICE_ALLOWED_EMAILS")
	if err := voiceGrant("payer@example.com", 0.05); err != nil {
		t.Fatal(err)
	}
	call := func(body string) map[string]interface{} {
		w := httptest.NewRecorder()
		voiceUsageHandler(w, voiceReq("POST", "/api/voice/usage", body, &JWTClaims{Email: "payer@example.com", DeviceID: "d1"}))
		if w.Code != http.StatusOK {
			t.Fatalf("usage: %d %s", w.Code, w.Body.String())
		}
		var out map[string]interface{}
		json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	out := call(`{"response_id":"resp_1","usage":` + probeUsage + `}`)
	bal := out["balance"].(map[string]interface{})
	cost := out["cost_usd"].(float64)
	// $0.05 − 2 × $0.0126 = $0.0248 left
	if out["duplicate"] != false || bal["remaining_usd"].(float64) < 0.0247 || bal["remaining_usd"].(float64) > 0.0249 {
		t.Fatalf("after 1st reply: cost %.5f balance %v", cost, bal)
	}
	again := call(`{"response_id":"resp_1","usage":` + probeUsage + `}`)
	if again["duplicate"] != true || again["balance"].(map[string]interface{})["remaining_usd"] != bal["remaining_usd"] {
		t.Fatalf("same response_id must not debit twice: %v", again)
	}
	out2 := call(`{"response_id":"resp_2","usage":` + probeUsage + `}`)
	b2 := out2["balance"].(map[string]interface{})
	if out2["enabled"] != false || b2["exhausted"] != true || b2["remaining_usd"].(float64) != 0 {
		t.Fatalf("balance exhausted → disabled, never negative: %v", out2)
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM voice_usage`).Scan(&n)
	if n != 2 {
		t.Fatalf("voice_usage rows = %d", n)
	}
	w := httptest.NewRecorder()
	voiceUsageHandler(w, voiceReq("POST", "/api/voice/usage", `{"usage":{}}`, &JWTClaims{Email: "payer@example.com"}))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing response_id: %d", w.Code)
	}
}

func TestVoiceUsageFailsClosedOnDBError(t *testing.T) {
	openVoiceTestDB(t)
	os.Unsetenv("VOICE_ALLOWED_EMAILS")
	voiceGrant("payer@example.com", 1.00)
	// break the usage table: the insert errors, nothing may be booked
	if _, err := db.Exec(`DROP TABLE voice_usage`); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	voiceUsageHandler(w, voiceReq("POST", "/api/voice/usage", `{"response_id":"resp_x","usage":`+probeUsage+`}`, &JWTClaims{Email: "payer@example.com", DeviceID: "d1"}))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("db error must be 503 retryable, got %d %s", w.Code, w.Body.String())
	}
	if rem := voiceRemainingMicro("payer@example.com"); rem != 1_000_000 {
		t.Fatalf("balance must be untouched after a failed booking: %d", rem)
	}
	// table back → the retry books exactly once
	voiceSchemaReady.Store(false)
	ensureVoiceSchema()
	for i := 0; i < 2; i++ {
		w = httptest.NewRecorder()
		voiceUsageHandler(w, voiceReq("POST", "/api/voice/usage", `{"response_id":"resp_x","usage":`+probeUsage+`}`, &JWTClaims{Email: "payer@example.com", DeviceID: "d1"}))
		if w.Code != http.StatusOK {
			t.Fatalf("retry %d: %d", i, w.Code)
		}
	}
	if rem := voiceRemainingMicro("payer@example.com"); rem < 974_000 || rem > 976_000 {
		t.Fatalf("one debit of 2×$0.0126 expected, remaining %d", rem)
	}
}

func TestVoiceGoogleDedupKeyIgnoresClientID(t *testing.T) {
	old := GOOGLE_PLAY_VERIFY_PURCHASES
	GOOGLE_PLAY_VERIFY_PURCHASES = false // verifier short-circuits to valid
	defer func() { GOOGLE_PLAY_VERIFY_PURCHASES = old }()
	oldVerify := voiceVerifyStorePurchase
	defer func() { voiceVerifyStorePurchase = oldVerify }()
	k1, err := oldVerify("google", "voice_minutes_15", "client-A", "tokenZ")
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := oldVerify("google", "voice_minutes_15", "client-B", "tokenZ")
	k3, _ := oldVerify("google", "voice_minutes_15", "", "tokenZ")
	if k1 != k2 || k2 != k3 || !strings.HasPrefix(k1, "gp_") {
		t.Fatalf("google dedup key must depend on the token only: %s %s %s", k1, k2, k3)
	}
	if k4, _ := oldVerify("google", "voice_minutes_15", "client-A", "tokenY"); k4 == k1 {
		t.Fatal("different tokens must not collide")
	}
}

func TestVoicePurchasePacks(t *testing.T) {
	openVoiceTestDB(t)
	os.Unsetenv("VOICE_ALLOWED_EMAILS")
	os.Unsetenv("VOICE_PUBLIC")
	oldVerify := voiceVerifyStorePurchase
	defer func() { voiceVerifyStorePurchase = oldVerify }()
	mode := "ok"
	voiceVerifyStorePurchase = func(store, productID, transactionID, token string) (string, error) {
		switch mode {
		case "down":
			return "", fmt.Errorf("%w: timeout", errVoiceVerifyUnavailable)
		case "bad":
			return "", errors.New("invalid signature")
		}
		return "txn_" + token, nil
	}
	buyer := &JWTClaims{Email: "Buyer@example.com", DeviceID: "d9"}
	call := func(body string) (int, map[string]interface{}) {
		w := httptest.NewRecorder()
		voicePurchaseHandler(w, voiceReq("POST", "/api/voice/purchase", body, buyer))
		var out map[string]interface{}
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	status := func() map[string]interface{} {
		w := httptest.NewRecorder()
		voiceStatusHandler(w, voiceReq("GET", "/api/voice/status", "", buyer))
		var out map[string]interface{}
		json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	if st := status(); st["available"] != false || st["enabled"] != false || len(st["packs"].([]interface{})) != 3 || st["minute_usd"] != 0.05 {
		t.Fatalf("stranger status: %v", st)
	}
	if code, _ := call(`{"store":"paypal","product_id":"voice_minutes_15","purchase_token":"t"}`); code != http.StatusBadRequest {
		t.Fatalf("store: %d", code)
	}
	if code, _ := call(`{"store":"apple","product_id":"voice_minutes_999","purchase_token":"t"}`); code != http.StatusBadRequest {
		t.Fatalf("unknown product: %d", code)
	}
	if code, _ := call(`{"store":"apple","product_id":"voice_minutes_15"}`); code != http.StatusBadRequest {
		t.Fatalf("no token: %d", code)
	}
	mode = "down"
	if code, _ := call(`{"store":"apple","product_id":"voice_minutes_15","purchase_token":"a1"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("store down must be 503: %d", code)
	}
	mode = "bad"
	if code, _ := call(`{"store":"apple","product_id":"voice_minutes_15","purchase_token":"a1"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid must be 400: %d", code)
	}
	if voiceRemainingMicro("buyer@example.com") != 0 {
		t.Fatal("nothing may be credited before a verified purchase")
	}
	mode = "ok"
	code, out := call(`{"store":"apple","product_id":"voice_minutes_15","purchase_token":"a1"}`)
	bal := out["balance"].(map[string]interface{})
	if code != http.StatusOK || out["duplicate"] != false || out["minutes_added"].(float64) != 15 || bal["remaining_minutes"].(float64) != 15 || out["enabled"] != true {
		t.Fatalf("first pack: %d %v", code, out)
	}
	if rem := voiceRemainingMicro("buyer@example.com"); rem != 750_000 {
		t.Fatalf("15 min = $0.75, got %d", rem)
	}
	code, out = call(`{"store":"apple","product_id":"voice_minutes_15","purchase_token":"a1"}`)
	if code != http.StatusOK || out["duplicate"] != true || out["minutes_added"].(float64) != 0 || voiceRemainingMicro("buyer@example.com") != 750_000 {
		t.Fatalf("replayed transaction must not credit twice: %v", out)
	}
	if code, out = call(`{"store":"google","product_id":"voice_minutes_120","transaction_id":"GPA.1","purchase_token":"g1"}`); code != http.StatusOK || out["balance"].(map[string]interface{})["remaining_minutes"].(float64) != 135 {
		t.Fatalf("google pack: %d %v", code, out)
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM voice_purchases`).Scan(&n)
	if n != 2 {
		t.Fatalf("voice_purchases rows = %d", n)
	}
	// Google: one valid token replayed under other transaction_ids credits nothing more (review r1)
	before := voiceRemainingMicro("buyer@example.com")
	for _, tid := range []string{"X1", "X2", ""} {
		if code, out := call(`{"store":"google","product_id":"voice_minutes_120","transaction_id":"` + tid + `","purchase_token":"g1"}`); code != http.StatusOK || out["duplicate"] != true {
			t.Fatalf("token replay with transaction_id %q must be a duplicate: %d %v", tid, code, out)
		}
	}
	if voiceRemainingMicro("buyer@example.com") != before {
		t.Fatal("a replayed Google token credited minutes again")
	}
	var price float64
	db.QueryRow(`SELECT price_usd FROM voice_purchases WHERE product_id = 'voice_minutes_120'`).Scan(&price)
	if price != 5.99 {
		t.Fatalf("pack price recorded for revenue: %v", price)
	}
	// a buyer sees the phone even without the allowlist; the balance drains by real usage
	if st := status(); st["available"] != true || st["enabled"] != true {
		t.Fatalf("buyer status: %v", st)
	}
	os.Setenv("VOICE_PUBLIC", "1")
	defer os.Unsetenv("VOICE_PUBLIC")
	w := httptest.NewRecorder()
	voiceStatusHandler(w, voiceReq("GET", "/api/voice/status", "", &JWTClaims{Email: "new@example.com"}))
	var st map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &st)
	if st["available"] != true || st["enabled"] != false {
		t.Fatalf("VOICE_PUBLIC: everyone sees the phone, nobody calls for free: %v", st)
	}
}
