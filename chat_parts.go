package main

// Chat uploads in small parts (A45, coordinator 01.12.2026 «да на отправку
// кусками»). On some RU mobile networks a chat POST stalls after exactly
// 4096 bytes (nginx access.log 24.11–01.12: 44 of 46 chatgpt 408s at
// rl=4096); gzip (chat_upload.go) does not help — p90 of a successful
// /api/chatgpt-stream request is 11 KB. The owner forbade a relay, so the app
// can send a large body as parts of at most chatPartMaxBytes:
//
//	POST /api/chatgpt-parts         raw part bytes; headers X-Upload-Id,
//	                                X-Part (0-based), X-Parts (total)
//	POST /api/chatgpt-stream/parts  {"upload_id", "encoding"} → the parts are
//	POST /api/chatgpt/parts         joined and handed, as the request body,
//	                                to the UNCHANGED chatGPTStreamProxy /
//	                                chatGPTProxy (same middlewares).
//
// Only added: the old routes and handlers are untouched, and the model is
// called exactly once, by the old handler (its stream_id single-flight still
// guards repeats). Parts live in memory for chatPartsTTL, keyed by the JWT
// identity, so one user can never finish another's upload; a finish may be
// repeated (lost response) until the TTL runs out.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	chatPartMaxBytes      = 3072                                                          // one part on the wire (coordinator: ≤3 KB)
	chatPartsMaxCount     = (aiRequestMaxBytes + chatPartMaxBytes - 1) / chatPartMaxBytes // a whole body never exceeds aiRequestMaxBytes
	chatPartsTTL          = 10 * time.Minute
	chatPartsPerIdentity  = 4        // uploads in flight per user
	chatPartsGlobalBytes  = 64 << 20 // all uploads together
	chatPartsFinishMaxLen = 1024     // the finish request's JSON
)

type chatUpload struct {
	parts   [][]byte
	have    int
	bytes   int
	created time.Time
}

type chatPartStore struct {
	mu      sync.Mutex
	uploads map[string]*chatUpload // identity + "\x00" + upload id
	bytes   int
	now     func() time.Time
}

var chatParts = &chatPartStore{uploads: map[string]*chatUpload{}, now: time.Now}

func chatPartsIdentity(c *JWTClaims) string {
	return c.Email + "\x00" + c.DeviceID
}

// sweep drops expired uploads; mu held.
func (s *chatPartStore) sweep(now time.Time) {
	for k, u := range s.uploads {
		if now.Sub(u.created) > chatPartsTTL {
			s.bytes -= u.bytes
			delete(s.uploads, k)
		}
	}
}

// put stores one part. Returns an HTTP status and a short error ("" = ok).
func (s *chatPartStore) put(identity, id string, idx, total int, data []byte) (int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.sweep(now)
	key := identity + "\x00" + id
	u := s.uploads[key]
	if u == nil {
		// A finished upload stays until the TTL (a lost finish response may
		// be repeated), but it must not block the user's next message: at the
		// cap the oldest COMPLETE upload of this user makes room. Only
		// chatPartsPerIdentity uploads still missing parts give 429.
		n := 0
		oldKey := ""
		var oldest *chatUpload
		prefix := identity + "\x00"
		for k, o := range s.uploads {
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			n++
			if o.have == len(o.parts) && (oldest == nil || o.created.Before(oldest.created)) {
				oldKey, oldest = k, o
			}
		}
		if n >= chatPartsPerIdentity {
			if oldest == nil {
				return http.StatusTooManyRequests, "too many uploads in flight"
			}
			s.bytes -= oldest.bytes
			delete(s.uploads, oldKey)
		}
		u = &chatUpload{parts: make([][]byte, total), created: now}
		s.uploads[key] = u
	}
	if len(u.parts) != total {
		return http.StatusBadRequest, "X-Parts differs from the first part"
	}
	old := u.parts[idx] // a repeated part replaces itself
	if s.bytes-len(old)+len(data) > chatPartsGlobalBytes {
		return http.StatusServiceUnavailable, "upload store full"
	}
	if old == nil {
		u.have++
	}
	u.parts[idx] = data
	u.bytes += len(data) - len(old)
	s.bytes += len(data) - len(old)
	return http.StatusOK, ""
}

// joined returns the whole body when every part is there.
func (s *chatPartStore) joined(identity, id string) ([]byte, int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(s.now())
	u := s.uploads[identity+"\x00"+id]
	if u == nil {
		return nil, http.StatusNotFound, "unknown or expired upload_id"
	}
	if u.have != len(u.parts) {
		return nil, http.StatusConflict, "upload incomplete: " + strconv.Itoa(u.have) + "/" + strconv.Itoa(len(u.parts))
	}
	return bytes.Join(u.parts, nil), http.StatusOK, ""
}

func chatPartsError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": msg})
}

// chatGPTPartUpload: POST /api/chatgpt-parts — one part of a chat body.
func chatGPTPartUpload(w http.ResponseWriter, r *http.Request) {
	claims, ok := r.Context().Value("claims").(*JWTClaims)
	if !ok {
		chatPartsError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	id := strings.TrimSpace(r.Header.Get("X-Upload-Id"))
	if !streamIDRe.MatchString(id) {
		chatPartsError(w, http.StatusBadRequest, "invalid X-Upload-Id")
		return
	}
	idx, err1 := strconv.Atoi(strings.TrimSpace(r.Header.Get("X-Part")))
	total, err2 := strconv.Atoi(strings.TrimSpace(r.Header.Get("X-Parts")))
	if err1 != nil || err2 != nil || total < 1 || total > chatPartsMaxCount || idx < 0 || idx >= total {
		chatPartsError(w, http.StatusBadRequest, "invalid X-Part / X-Parts")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, chatPartMaxBytes))
	if err != nil {
		chatPartsError(w, http.StatusRequestEntityTooLarge, "part too large")
		return
	}
	if len(data) == 0 {
		chatPartsError(w, http.StatusBadRequest, "empty part")
		return
	}
	if status, msg := chatParts.put(chatPartsIdentity(claims), id, idx, total, data); msg != "" {
		chatPartsError(w, status, msg)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "part": idx})
}

// chatGPTPartsFinish wraps an existing chat handler: the joined parts become
// the request body (with the original Content-Encoding) and next runs as if
// the body had arrived in one piece.
func chatGPTPartsFinish(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, ok := r.Context().Value("claims").(*JWTClaims)
		if !ok {
			chatPartsError(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		var req struct {
			UploadID string `json:"upload_id"`
			Encoding string `json:"encoding"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, chatPartsFinishMaxLen)).Decode(&req); err != nil {
			chatPartsError(w, http.StatusBadRequest, "invalid request")
			return
		}
		if !streamIDRe.MatchString(req.UploadID) {
			chatPartsError(w, http.StatusBadRequest, "invalid upload_id")
			return
		}
		enc := strings.ToLower(strings.TrimSpace(req.Encoding))
		if enc != "" && enc != "gzip" {
			chatPartsError(w, http.StatusBadRequest, "unsupported encoding")
			return
		}
		body, status, msg := chatParts.joined(chatPartsIdentity(claims), req.UploadID)
		if msg != "" {
			chatPartsError(w, status, msg)
			return
		}
		r2 := r.Clone(r.Context())
		r2.Body = io.NopCloser(bytes.NewReader(body))
		r2.ContentLength = int64(len(body))
		r2.Header.Del("Content-Encoding")
		if enc == "gzip" {
			r2.Header.Set("Content-Encoding", "gzip")
		}
		r2.Header.Set("Content-Type", "application/json")
		next(w, r2)
	}
}
