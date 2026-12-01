package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func partsClaims(r *http.Request, email, device string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), "claims", &JWTClaims{Email: email, DeviceID: device}))
}

func freshChatParts(t *testing.T) *time.Time {
	t.Helper()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	old := chatParts
	chatParts = &chatPartStore{uploads: map[string]*chatUpload{}, now: func() time.Time { return now }}
	t.Cleanup(func() { chatParts = old })
	return &now
}

func putPart(t *testing.T, email, id string, idx, total int, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "/api/chatgpt-parts", bytes.NewReader(data))
	r.Header.Set("X-Upload-Id", id)
	r.Header.Set("X-Part", strconv.Itoa(idx))
	r.Header.Set("X-Parts", strconv.Itoa(total))
	w := httptest.NewRecorder()
	chatGPTPartUpload(w, partsClaims(r, email, "dev1"))
	return w
}

func splitParts(b []byte) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		n := chatPartMaxBytes
		if len(b) < n {
			n = len(b)
		}
		out = append(out, b[:n])
		b = b[n:]
	}
	return out
}

// captured is what the wrapped (old) handler received.
type captured struct {
	calls    int
	body     []byte
	encoding string
	length   int64
}

func (c *captured) handler(w http.ResponseWriter, r *http.Request) {
	c.calls++
	c.body, _ = io.ReadAll(r.Body)
	c.encoding = r.Header.Get("Content-Encoding")
	c.length = r.ContentLength
	w.WriteHeader(http.StatusOK)
}

func finish(t *testing.T, next http.HandlerFunc, email, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "/api/chatgpt-stream/parts", strings.NewReader(body))
	w := httptest.NewRecorder()
	chatGPTPartsFinish(next)(w, partsClaims(r, email, "dev1"))
	return w
}

func TestChatPartsJoinedBodyReachesOldHandler(t *testing.T) {
	freshChatParts(t)
	payload, _ := json.Marshal(map[string]interface{}{"stream_id": "abcdefgh123", "messages": []map[string]string{{"role": "user", "content": strings.Repeat("Сатурн в 7-м доме. ", 900)}}})
	parts := splitParts(payload)
	if len(parts) < 3 {
		t.Fatalf("want several parts, got %d", len(parts))
	}
	// out of order, and one part sent twice (a client retry)
	order := []int{2, 0, 1}
	for i := 3; i < len(parts); i++ {
		order = append(order, i)
	}
	order = append(order, 1)
	for _, i := range order {
		if w := putPart(t, "a@x", "upload_0001", i, len(parts), parts[i]); w.Code != 200 {
			t.Fatalf("part %d: %d %s", i, w.Code, w.Body)
		}
	}
	var c captured
	if w := finish(t, c.handler, "a@x", `{"upload_id":"upload_0001"}`); w.Code != 200 {
		t.Fatalf("finish: %d %s", w.Code, w.Body)
	}
	if c.calls != 1 || !bytes.Equal(c.body, payload) || c.length != int64(len(payload)) || c.encoding != "" {
		t.Fatalf("old handler got calls=%d len=%d enc=%q equal=%v", c.calls, len(c.body), c.encoding, bytes.Equal(c.body, payload))
	}
	// a repeated finish (lost response) works until the TTL; the old
	// handler's stream_id single-flight decides about the model call.
	if w := finish(t, c.handler, "a@x", `{"upload_id":"upload_0001"}`); w.Code != 200 || c.calls != 2 {
		t.Fatalf("repeat finish: %d calls=%d", w.Code, c.calls)
	}
}

func TestChatPartsGzipBodyDecodesInOldDecoder(t *testing.T) {
	freshChatParts(t)
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	zw.Write([]byte(`{"stream_id":"gzipgzip01","model":"gpt-4.1-mini"}`))
	zw.Close()
	parts := splitParts(zb.Bytes())
	for i, p := range parts {
		putPart(t, "a@x", "upload_gz01", i, len(parts), p)
	}
	var got ChatGPTProxyRequest
	next := func(w http.ResponseWriter, r *http.Request) {
		if err := decodeAIRequest(w, r, &got); err != nil {
			t.Errorf("decodeAIRequest: %v", err)
		}
	}
	finish(t, next, "a@x", `{"upload_id":"upload_gz01","encoding":"gzip"}`)
	if got.StreamID != "gzipgzip01" {
		t.Fatalf("decoded stream_id %q", got.StreamID)
	}
}

func TestChatPartsRejects(t *testing.T) {
	now := freshChatParts(t)
	var c captured
	// part over 3 KB
	if w := putPart(t, "a@x", "upload_big1", 0, 1, bytes.Repeat([]byte("x"), chatPartMaxBytes+1)); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("big part: %d", w.Code)
	}
	// bad headers
	for _, tc := range []struct {
		id         string
		idx, total int
	}{{"short", 0, 1}, {"upload_ok01", 1, 1}, {"upload_ok01", -1, 2}, {"upload_ok01", 0, 0}, {"upload_ok01", 0, chatPartsMaxCount + 1}} {
		if w := putPart(t, "a@x", tc.id, tc.idx, tc.total, []byte("x")); w.Code != http.StatusBadRequest {
			t.Fatalf("%+v: %d", tc, w.Code)
		}
	}
	// incomplete → 409, old handler not called
	putPart(t, "a@x", "upload_inc1", 0, 2, []byte("{"))
	if w := finish(t, c.handler, "a@x", `{"upload_id":"upload_inc1"}`); w.Code != http.StatusConflict || c.calls != 0 {
		t.Fatalf("incomplete: %d calls=%d", w.Code, c.calls)
	}
	// total changed mid-upload → 400
	if w := putPart(t, "a@x", "upload_inc1", 1, 3, []byte("}")); w.Code != http.StatusBadRequest {
		t.Fatalf("total change: %d", w.Code)
	}
	// another user cannot finish this upload
	putPart(t, "a@x", "upload_own1", 0, 1, []byte("{}"))
	if w := finish(t, c.handler, "b@x", `{"upload_id":"upload_own1"}`); w.Code != http.StatusNotFound || c.calls != 0 {
		t.Fatalf("foreign finish: %d calls=%d", w.Code, c.calls)
	}
	// unsupported encoding
	if w := finish(t, c.handler, "a@x", `{"upload_id":"upload_own1","encoding":"br"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("encoding: %d", w.Code)
	}
	// expired after the TTL
	*now = now.Add(chatPartsTTL + time.Second)
	if w := finish(t, c.handler, "a@x", `{"upload_id":"upload_own1"}`); w.Code != http.StatusNotFound || c.calls != 0 {
		t.Fatalf("expired: %d calls=%d", w.Code, c.calls)
	}
	if chatParts.bytes != 0 || len(chatParts.uploads) != 0 {
		t.Fatalf("sweep left %d bytes, %d uploads", chatParts.bytes, len(chatParts.uploads))
	}
}

func TestChatPartsLimits(t *testing.T) {
	freshChatParts(t)
	for i := 0; i < chatPartsPerIdentity; i++ {
		if w := putPart(t, "a@x", "upload_lim"+strconv.Itoa(i), 0, 2, []byte("x")); w.Code != 200 {
			t.Fatalf("upload %d: %d", i, w.Code)
		}
	}
	if w := putPart(t, "a@x", "upload_limX", 0, 2, []byte("x")); w.Code != http.StatusTooManyRequests {
		t.Fatalf("per-user cap: %d", w.Code)
	}
	if w := putPart(t, "b@x", "upload_limX", 0, 2, []byte("x")); w.Code != 200 {
		t.Fatalf("other user unaffected: %d", w.Code)
	}
	// global byte cap; a repeated part is counted once
	chatParts.bytes = chatPartsGlobalBytes - 1
	if w := putPart(t, "b@x", "upload_limX", 1, 2, []byte("xy")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("global cap: %d", w.Code)
	}
	if w := putPart(t, "b@x", "upload_limX", 0, 2, []byte("y")); w.Code != 200 {
		t.Fatalf("same-size replacement under the cap: %d", w.Code)
	}
}

func TestChatPartsMaxCountCoversMaxBody(t *testing.T) {
	if chatPartsMaxCount*chatPartMaxBytes < aiRequestMaxBytes {
		t.Fatalf("%d parts × %d B < %d", chatPartsMaxCount, chatPartMaxBytes, aiRequestMaxBytes)
	}
}

// A45 r-fix: finished uploads stay repeatable until the TTL but never block
// the user's next message; only uploads still missing parts count to 429.
func TestChatPartsCompleteUploadsDoNotBlockNext(t *testing.T) {
	now := freshChatParts(t)
	var c captured
	for i := 0; i < chatPartsPerIdentity+3; i++ {
		*now = now.Add(time.Second)
		id := "upload_msg" + strconv.Itoa(i)
		if w := putPart(t, "a@x", id, 0, 1, []byte("{}")); w.Code != 200 {
			t.Fatalf("message %d: %d %s", i, w.Code, w.Body)
		}
		if w := finish(t, c.handler, "a@x", `{"upload_id":"`+id+`"}`); w.Code != 200 {
			t.Fatalf("finish %d: %d", i, w.Code)
		}
	}
	if len(chatParts.uploads) != chatPartsPerIdentity || chatParts.bytes != 2*chatPartsPerIdentity {
		t.Fatalf("kept %d uploads, %d bytes", len(chatParts.uploads), chatParts.bytes)
	}
	// the newest finished upload is still repeatable; the oldest made room
	last := "upload_msg" + strconv.Itoa(chatPartsPerIdentity+2)
	if w := finish(t, c.handler, "a@x", `{"upload_id":"`+last+`"}`); w.Code != 200 {
		t.Fatalf("repeat newest: %d", w.Code)
	}
	if w := finish(t, c.handler, "a@x", `{"upload_id":"upload_msg0"}`); w.Code != http.StatusNotFound {
		t.Fatalf("oldest should be evicted: %d", w.Code)
	}
}
