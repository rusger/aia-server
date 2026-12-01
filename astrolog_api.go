package main

import (
    "bytes"
    "context"
    "crypto/ecdsa"
    "crypto/hmac"
    "crypto/rand"
    "crypto/sha256"
    "crypto/tls"
    "crypto/x509"
    "database/sql"
    "encoding/base64"
    "encoding/hex"
    "encoding/json"
    "encoding/pem"
    "fmt"
    "io"
    "log"
    "math/big"
    "net"
    "net/http"
    "net/smtp"
    "net/url"
    "os"
    "os/exec"
    "regexp"
    "sort"
    "strconv"
    "strings"
    "sync"
    "time"
    "unicode/utf8"

    "github.com/golang-jwt/jwt/v5"
    "github.com/gorilla/mux"
    "github.com/rs/cors"
    "golang.org/x/time/rate"
    _ "modernc.org/sqlite"
)

// Configuration
var (
    SECRET_KEY         = getEnv("ASTROLOG_SECRET_KEY", "your-very-secret-key-change-this") // Legacy HMAC key (deprecated)
    JWT_SECRET_KEY     string                                                               // JWT signing key (loaded/generated on startup)
    PORT               = getEnv("PORT", "8080")
    TLS_CERT_FILE      = getEnv("TLS_CERT_FILE", "")
    TLS_KEY_FILE       = getEnv("TLS_KEY_FILE", "")
    OPENAI_API_KEY     = getEnv("OPENAI_API_KEY", "")
    USE_HTTPS          = getEnv("USE_HTTPS", "false")
    ACCESS_TOKEN_EXP   = 24 * time.Hour  // Access tokens expire in 24 hours
    REFRESH_TOKEN_EXP  = 30 * 24 * time.Hour // Refresh tokens expire in 30 days
    JWT_SECRET_FILE    = "jwt_secret.key" // File to persist JWT secret
    MAX_ACTIVE_DEVICES = 10 // Max concurrently logged-in devices per email (subscription sharing guard)

    // SMTP Configuration for email auth
    SMTP_HOST          = getEnv("SMTP_HOST", "smtp.office365.com")
    SMTP_PORT          = getEnv("SMTP_PORT", "587")
    SMTP_USER          = getEnv("SMTP_USER", "")
    SMTP_PASSWORD      = getEnv("SMTP_PASSWORD", "")
    SMTP_FROM          = getEnv("SMTP_FROM", "Astrolytix <noreply@astrolytix.com>")
    AUTH_CODE_EXP      = 10 * time.Minute // Auth codes expire in 10 minutes

    // Microsoft Graph API for sending mail (replaces deprecated SMTP Basic Auth).
    // If GRAPH_TENANT_ID is set, the server uses Graph; otherwise falls back to
    // the legacy SMTP path (which Microsoft has been progressively disabling).
    GRAPH_TENANT_ID     = getEnv("GRAPH_TENANT_ID", "")
    GRAPH_CLIENT_ID     = getEnv("GRAPH_CLIENT_ID", "")
    GRAPH_CLIENT_SECRET = getEnv("GRAPH_CLIENT_SECRET", "")
    GRAPH_SENDER        = getEnv("GRAPH_SENDER", "noreply@astrolytix.com")

    // AI Model Configuration (server-controlled, changeable without app rebuild)
    MODEL_SUPER   = getEnv("MODEL_SUPER", "gpt-4.1")       // Super tier (was o1)
    MODEL_PREMIUM = getEnv("MODEL_PREMIUM", "gpt-4.1-mini") // Paid/trial tier (was gpt-4o)
    MODEL_ECONOMY = getEnv("MODEL_ECONOMY", "gpt-4o-mini")  // Free tier after trial

    // Google Play In-App Purchase verification
    GOOGLE_PLAY_PACKAGE_NAME     = getEnv("GOOGLE_PLAY_PACKAGE_NAME", "com.astrolytix.app")
    GOOGLE_PLAY_CREDENTIALS_FILE = getEnv("GOOGLE_PLAY_CREDENTIALS_FILE", "") // Path to service account JSON
    GOOGLE_PLAY_VERIFY_PURCHASES = getEnv("GOOGLE_PLAY_VERIFY_PURCHASES", "false") == "true"
)

// JWT Claims structure
type JWTClaims struct {
    Email              string `json:"email"`               // Primary user identity
    DeviceID           string `json:"device_id,omitempty"` // Optional device tracking
    SubscriptionType   string `json:"subscription_type"`
    SubscriptionLength string `json:"subscription_length"`
    TokenType          string `json:"token_type"` // "access" or "refresh"
    jwt.RegisteredClaims
}

// Auth response with tokens
type AuthTokensResponse struct {
    Success      bool   `json:"success"`
    AccessToken  string `json:"access_token"`
    RefreshToken string `json:"refresh_token"`
    ExpiresIn    int64  `json:"expires_in"` // seconds until access token expires
    Message      string `json:"message,omitempty"`
    Error        string `json:"error,omitempty"`
}

// Token refresh request
type TokenRefreshRequest struct {
    RefreshToken string `json:"refresh_token"`
}

// Generate a random secret for JWT if not provided
func generateRandomSecret() string {
    bytes := make([]byte, 32)
    if _, err := rand.Read(bytes); err != nil {
        log.Fatal("Failed to generate random secret:", err)
    }
    return base64.URLEncoding.EncodeToString(bytes)
}

// Load or generate JWT secret key (persists to file)
func initJWTSecret() error {
    // Check if secret file exists
    if _, err := os.Stat(JWT_SECRET_FILE); err == nil {
        // File exists, read it
        data, err := os.ReadFile(JWT_SECRET_FILE)
        if err != nil {
            return fmt.Errorf("failed to read JWT secret file: %v", err)
        }
        JWT_SECRET_KEY = string(data)
        log.Printf("✅ JWT secret loaded from %s", JWT_SECRET_FILE)
        return nil
    }

    // File doesn't exist, generate new secret
    JWT_SECRET_KEY = generateRandomSecret()

    // Save to file with restricted permissions (0600 = read/write for owner only)
    err := os.WriteFile(JWT_SECRET_FILE, []byte(JWT_SECRET_KEY), 0600)
    if err != nil {
        return fmt.Errorf("failed to save JWT secret to file: %v", err)
    }

    log.Printf("✅ JWT secret generated and saved to %s", JWT_SECRET_FILE)
    log.Printf("   Secret will be reused on server restarts")
    return nil
}

// Request structure
type AstrologRequest struct {
    Date      string `json:"date"`      // "month day year"
    Time      string `json:"time"`      // "HH:MM"
    Timezone  string `json:"timezone"`  // GMT offset
    Longitude string `json:"longitude"`
    Latitude  string `json:"latitude"`
    ChartType string `json:"chart_type,omitempty"` // "natal" or "navamsha"
    DeviceID  string `json:"device_id"`
    Signature string `json:"signature"`
    Timestamp int64  `json:"timestamp"` // Unix timestamp for replay attack prevention
}

// Response structure
type AstrologResponse struct {
    Success bool   `json:"success"`
    Data    string `json:"data,omitempty"`
    Command string `json:"command,omitempty"`
    Error   string `json:"error,omitempty"`
}

// User registration request
type UserRegisterRequest struct {
    DeviceID           string `json:"device_id"`           // STABLE device identifier
    SubscriptionType   string `json:"subscription_type"`   // "free" or "paid"
    SubscriptionLength string `json:"subscription_length"` // "monthly" or "yearly"
    Timestamp          int64  `json:"timestamp"`           // Unix timestamp
    Signature          string `json:"signature"`           // HMAC signature
}

// User registration response
type UserRegisterResponse struct {
    Success bool   `json:"success"`
    Message string `json:"message,omitempty"`
    Error   string `json:"error,omitempty"`
}

// ChatGPT proxy request
type ChatGPTProxyRequest struct {
    Messages   []map[string]string `json:"messages"`
    Model      string              `json:"model"`
    Temperature float64            `json:"temperature,omitempty"`
    MaxTokens   int                `json:"max_tokens,omitempty"`
    DeviceID    string             `json:"device_id"`
    Timestamp   int64              `json:"timestamp"`
    Signature   string             `json:"signature"`
    // Optional cost-accounting tag. Lets overhead calls (the answer-specificity
    // "barnum_judge" / "barnum_fix" passes) be logged in api_calls under their
    // own call_type. Defaults to "chatgpt" when empty.
    CallType    string             `json:"call_type,omitempty"`
    // Optional chain id (2026-10-26): one id per user-visible answer, shared
    // by the main call and every overhead pass on it (claim_audit,
    // grounding_fix, barnum_*, yoga_fix) and by the guard/corpus/arbiter
    // rows, so the number of calls an answer really cost is countable.
    // Stored as given (clamped); empty for older clients.
    AnswerID    string             `json:"answer_id,omitempty"`
    // Optional per-attempt id (07.11.2026, chatgpt_resume.go): the client
    // generates one per /api/chatgpt-stream call; a repeat with the same id
    // replays the buffered answer instead of asking the model again, and
    // /api/chatgpt-stream/resume picks a dropped stream up by it.
    StreamID    string             `json:"stream_id,omitempty"`
}

// ChatGPT proxy response
type ChatGPTProxyResponse struct {
    Success bool   `json:"success"`
    Content string `json:"content,omitempty"`
    Error   string `json:"error,omitempty"`
    // Code is a stable machine-readable reason the client can branch on
    // ("daily_limit"), so hitting the AI quota shows the upgrade sheet instead
    // of a generic error. Old clients ignore the extra field.
    Code string `json:"code,omitempty"`
    // Guard: the app's fact-guard policy (guard_policy.go). Nil = no field.
    Guard *guardPolicyWire `json:"guard,omitempty"`
    // Tier and ResetAt let that sheet say something true about the limit
    // without the app hardcoding numbers that change server-side.
    Tier    string `json:"tier,omitempty"`
    ResetAt string `json:"reset_at,omitempty"`
}

// Email auth request - request code
type EmailAuthRequestCode struct {
    Email    string `json:"email"`
    DeviceID string `json:"device_id"` // Optional - to link email with device
}

// Email auth request - verify code
type EmailAuthVerifyCode struct {
    Email      string `json:"email"`
    Code       string `json:"code"`
    DeviceID   string `json:"device_id"`   // Device to associate with this email
    DeviceName string `json:"device_name"` // Human-readable name for "My Devices"
    Platform   string `json:"platform"`    // "iOS" / "Android"
}

// Email auth response
type EmailAuthResponse struct {
    Success      bool   `json:"success"`
    Message      string `json:"message,omitempty"`
    Error        string `json:"error,omitempty"`
    Code         string `json:"code,omitempty"` // machine-readable error, e.g. "device_limit"
    AccessToken  string `json:"access_token,omitempty"`
    RefreshToken string `json:"refresh_token,omitempty"`
    ExpiresIn    int64  `json:"expires_in,omitempty"`
    Email        string `json:"email,omitempty"` // the signed-in account (link login: the app doesn't know it)
}

// Admin subscription grant request
type AdminGrantSubscriptionRequest struct {
    Email              string `json:"email"`
    SubscriptionType   string `json:"subscription_type"`   // "paid" or "free"
    SubscriptionLength string `json:"subscription_length"` // "monthly", "yearly", "lifetime"
    DurationDays       int    `json:"duration_days"`       // Number of days (0 = permanent/lifetime)
    AdminEmail         string `json:"admin_email"`         // Must match hardcoded admin email
    AdminSecret        string `json:"admin_secret"`        // Secret key for admin operations (REQUIRED)
    VerificationCode   string `json:"verification_code"`   // 6-digit code sent to admin email
}

// Bot grant subscription request (no 2FA - authenticated via BOT_API_SECRET)
type BotGrantSubscriptionRequest struct {
    BotSecret          string `json:"bot_secret"`
    Email              string `json:"email"`
    SubscriptionType   string `json:"subscription_type"`   // "paid" or "free"
    SubscriptionLength string `json:"subscription_length"` // "monthly", "yearly", "lifetime"
    DurationDays       int    `json:"duration_days"`
    TransactionID      string `json:"transaction_id"`
    PaymentMethod      string `json:"payment_method"` // "yookassa", "stars", "crypto"
}

// Admin code request (step 1)
type AdminRequestCodeRequest struct {
    AdminEmail  string `json:"admin_email"`
    AdminSecret string `json:"admin_secret"`
}

// Purchase record request
type RecordPurchaseRequest struct {
    ProductID          string `json:"product_id"`
    TransactionID      string `json:"transaction_id"`
    PurchaseToken      string `json:"purchase_token"` // Google Play purchase token for verification
    PurchaseDate       string `json:"purchase_date"`
    ExpiryDate         string `json:"expiry_date"`
    SubscriptionType   string `json:"subscription_type"`
    SubscriptionLength string `json:"subscription_length"`
    Store              string `json:"store"`             // "apple" or "google"
    AppAccountToken    string `json:"app_account_token"` // StoreKit appAccountToken (UUID) for S2S attribution
    IsTrial            bool   `json:"is_trial"`          // true when this purchase is a free-trial intro period (C2: suppresses the first-paid email)
}

// Admin hardcoded emails (can grant subscriptions)
var ADMIN_EMAILS = []string{
    "somasuryagnilocana@gmail.com",
    // Add more admin emails here
}

// Admin secret key (REQUIRED - set via environment variable)
// Generate with: openssl rand -hex 32
var ADMIN_SECRET_KEY = getEnv("ADMIN_SECRET_KEY", "")

// Bot API secret key - used by Telegram bot to grant subscriptions without 2FA
// Generate with: openssl rand -hex 32
var BOT_API_SECRET = getEnv("BOT_API_SECRET", "")

// Device rate limiter
type DeviceLimiter struct {
    limiters map[string]*rate.Limiter
    mu       sync.RWMutex
}

func NewDeviceLimiter() *DeviceLimiter {
    return &DeviceLimiter{
        limiters: make(map[string]*rate.Limiter),
    }
}

func (dl *DeviceLimiter) GetLimiter(deviceID string) *rate.Limiter {
    dl.mu.Lock()
    defer dl.mu.Unlock()

    limiter, exists := dl.limiters[deviceID]
    if !exists {
        // Allow burst of 20 requests for Power Periods feature (needs ~5-10 per batch)
        // Then 10 requests per second for sustained use
        // Still protected by IP limiter (30/sec) against mass-device attacks
        limiter = rate.NewLimiter(rate.Limit(10), 20)
        dl.limiters[deviceID] = limiter
    }

    // Clean old limiters (simple memory management)
    if len(dl.limiters) > 10000 {
        dl.limiters = make(map[string]*rate.Limiter)
    }

    return limiter
}

var deviceLimiter = NewDeviceLimiter()

// IP rate limiter - protects against attackers using many fake device IDs from same IP
type IPLimiter struct {
	limiters map[string]*rate.Limiter
	mu       sync.RWMutex
}

func NewIPLimiter() *IPLimiter {
	return &IPLimiter{
		limiters: make(map[string]*rate.Limiter),
	}
}

func (il *IPLimiter) GetLimiter(ip string) *rate.Limiter {
	il.mu.Lock()
	defer il.mu.Unlock()

	limiter, exists := il.limiters[ip]
	if !exists {
		// Allow 30 requests per second per IP with burst of 50
		// Legitimate: 1 user = ~5 req/burst, even 5 users on same WiFi = 25 req
		// Attack: 100 fake devices from 1 IP hitting limits quickly
		limiter = rate.NewLimiter(rate.Limit(30), 50)
		il.limiters[ip] = limiter
	}

	// Clean old limiters periodically (simple memory management)
	if len(il.limiters) > 50000 {
		il.limiters = make(map[string]*rate.Limiter)
	}

	return limiter
}

var ipLimiter = NewIPLimiter()

// Registration rate limiter - prevents mass device creation from single IP
type RegistrationLimiter struct {
	limiters map[string]*rate.Limiter
	mu       sync.RWMutex
}

func NewRegistrationLimiter() *RegistrationLimiter {
	return &RegistrationLimiter{
		limiters: make(map[string]*rate.Limiter),
	}
}

func (rl *RegistrationLimiter) GetLimiter(ip string) *rate.Limiter {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	limiter, exists := rl.limiters[ip]
	if !exists {
		// Allow 10 device registrations per IP per hour (burst of 10, refill 1 every 6 min)
		// Legitimate: family sharing WiFi might register 3-4 devices
		// Attack: can only create 10 fake devices per hour per IP
		limiter = rate.NewLimiter(rate.Every(6*time.Minute), 10)
		rl.limiters[ip] = limiter
	}

	// Clean old limiters periodically
	if len(rl.limiters) > 50000 {
		rl.limiters = make(map[string]*rate.Limiter)
	}

	return limiter
}

var registrationLimiter = NewRegistrationLimiter()

// Admin endpoint guard:
//   1. IPs in ADMIN_ALLOWED_IPS env (comma-separated) bypass all checks.
//   2. Per-IP token bucket throttles abuse without locking out retries.
//   3. After 5 failed attempts (403/401) within 15 min from one IP, the IP
//      is locked for 15 min — owner-style brute-force protection that does
//      not punish honest typos as long as you eventually succeed.
type adminFailEntry struct {
    count       int
    firstFailAt time.Time
    lockedUntil time.Time
}

type AdminGuard struct {
    failures   map[string]*adminFailEntry
    perIP      map[string]*rate.Limiter
    allowedIPs map[string]bool
    mu         sync.Mutex
}

const (
    adminFailWindow   = 15 * time.Minute
    adminFailLimit    = 5
    adminLockDuration = 15 * time.Minute
)

func NewAdminGuard() *AdminGuard {
    g := &AdminGuard{
        failures:   make(map[string]*adminFailEntry),
        perIP:      make(map[string]*rate.Limiter),
        allowedIPs: make(map[string]bool),
    }
    raw := getEnv("ADMIN_ALLOWED_IPS", "")
    for _, ip := range strings.Split(raw, ",") {
        ip = strings.TrimSpace(ip)
        if ip != "" {
            g.allowedIPs[ip] = true
        }
    }
    if len(g.allowedIPs) > 0 {
        log.Printf("🛡  Admin allowlist: %d IP(s) bypass admin rate limiter", len(g.allowedIPs))
    } else {
        log.Println("🛡  Admin allowlist: empty (set ADMIN_ALLOWED_IPS to bypass lockout for owner IPs)")
    }
    return g
}

func (g *AdminGuard) IsAllowed(ip string) bool {
    return g.allowedIPs[ip]
}

// CheckAndRateLimit returns (allowed, retryAfterSeconds).
func (g *AdminGuard) CheckAndRateLimit(ip string) (bool, int) {
    if g.IsAllowed(ip) {
        return true, 0
    }
    g.mu.Lock()
    defer g.mu.Unlock()

    now := time.Now()
    if e, ok := g.failures[ip]; ok && now.Before(e.lockedUntil) {
        return false, int(time.Until(e.lockedUntil).Seconds()) + 1
    }

    lim, ok := g.perIP[ip]
    if !ok {
        // 10 burst, refill 1 every 6 sec → ~10/min sustained, plenty for an honest admin.
        lim = rate.NewLimiter(rate.Every(6*time.Second), 10)
        g.perIP[ip] = lim
    }
    if !lim.Allow() {
        return false, 6
    }
    if len(g.perIP) > 50000 {
        g.perIP = make(map[string]*rate.Limiter)
    }
    return true, 0
}

func (g *AdminGuard) RecordFail(ip string) {
    if g.IsAllowed(ip) {
        return
    }
    g.mu.Lock()
    defer g.mu.Unlock()

    now := time.Now()
    e, ok := g.failures[ip]
    if !ok || now.Sub(e.firstFailAt) > adminFailWindow {
        g.failures[ip] = &adminFailEntry{count: 1, firstFailAt: now}
        return
    }
    e.count++
    if e.count >= adminFailLimit {
        e.lockedUntil = now.Add(adminLockDuration)
        log.Printf("🚫 Admin lockout: ip=%s locked for %s after %d failed attempts",
            ip, adminLockDuration, e.count)
    }
}

func (g *AdminGuard) RecordSuccess(ip string) {
    g.mu.Lock()
    defer g.mu.Unlock()
    delete(g.failures, ip)
}

var adminGuard = NewAdminGuard()

// statusCapturingWriter records the HTTP status to let the middleware decide
// whether the call counted as a failure.
type statusCapturingWriter struct {
    http.ResponseWriter
    status int
}

func (s *statusCapturingWriter) WriteHeader(code int) {
    s.status = code
    s.ResponseWriter.WriteHeader(code)
}

// adminGuardMiddleware enforces allowlist bypass + lockout + per-IP rate limit
// on every wrapped admin handler. It infers fail/success from the response
// status: 401/403 (and 400 with an empty admin secret) count as failures; 2xx
// clears the failure record.
func adminGuardMiddleware(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        ip := getClientIP(r)
        allowed, retry := adminGuard.CheckAndRateLimit(ip)
        if !allowed {
            w.Header().Set("Retry-After", strconv.Itoa(retry))
            w.Header().Set("Content-Type", "application/json")
            w.WriteHeader(http.StatusTooManyRequests)
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": false,
                "error":   fmt.Sprintf("Too many attempts. Try again in %d seconds.", retry),
            })
            log.Printf("🛑 [adminGuard] %s blocked (retry %ds) — path=%s", ip, retry, r.URL.Path)
            return
        }
        sw := &statusCapturingWriter{ResponseWriter: w, status: http.StatusOK}
        next(sw, r)
        switch {
        case sw.status == http.StatusUnauthorized || sw.status == http.StatusForbidden:
            adminGuard.RecordFail(ip)
        case sw.status >= 200 && sw.status < 300:
            adminGuard.RecordSuccess(ip)
        }
    }
}

// Helper to extract client IP from request (handles proxies).
// Forwarded headers are only trusted when the request actually arrived through
// the local nginx reverse proxy. On a direct hit to :8081 they are supplied by
// the caller and must be ignored, otherwise anyone can spoof an allowlisted IP.
func getClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}

	if host == "127.0.0.1" || host == "::1" {
		// nginx overwrites X-Real-IP with $remote_addr, so it cannot be forged.
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
		// Fall back to X-Forwarded-For. nginx appends the peer it observed via
		// $proxy_add_x_forwarded_for, so the LAST element is the trustworthy
		// one — the first is whatever the client chose to send.
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			ips := strings.Split(xff, ",")
			return strings.TrimSpace(ips[len(ips)-1])
		}
	}

	return host
}

// botRenewalURL returns the external renewal URL (Telegram bot deep link),
// loaded once from env. Empty string disables external renewal entirely —
// in that case the server NEVER returns a renewal_url to clients, regardless
// of payment method. Set BOT_RENEWAL_URL=https://t.me/<botname> to enable.
var botRenewalURL = os.Getenv("BOT_RENEWAL_URL")

// isRURequest is the server-side gate that decides whether a client should
// see hints about external (non-IAP) payment options. Apple/Google policy
// forbids surfacing alternative payment paths inside the app; we only
// surface them to clearly-Russian audiences where IAP is unavailable.
//
// Conservative on purpose: false negatives (real RU users not seeing the
// hint) are acceptable; false positives (App Reviewers seeing it) are NOT.
// Currently uses Accept-Language as the primary signal — real reviewers'
// devices have en-* locale; Russian users have ru-* locale. CF-IPCountry
// is also honoured if Cloudflare is in front. IP CIDR check left as TODO
// for when a vetted RU range list is available.
func isRURequest(r *http.Request) bool {
    if r == nil {
        return false
    }
    if cc := strings.ToUpper(r.Header.Get("CF-IPCountry")); cc == "RU" {
        return true
    }
    al := strings.ToLower(r.Header.Get("Accept-Language"))
    if strings.HasPrefix(al, "ru") || strings.Contains(al, ",ru") || strings.Contains(al, " ru") {
        return true
    }
    return false
}

// computeRenewalChannel decides which renewal flow the client should show.
// "apple_iap" / "google_iap" → native store Manage Subscriptions
// "external"                  → renewal_url (Telegram bot)
// "none"                      → no renewal CTA at all
//
// The result is policy-safe: "external" is only returned when we are
// confident the client should see external options (existing YooKassa
// customers, or RU-locale free users who can't use IAP at all).
func computeRenewalChannel(lastPaymentMethod string, subscriptionType string, isRU bool) string {
    switch lastPaymentMethod {
    case "apple":
        return "apple_iap"
    case "google":
        return "google_iap"
    case "yookassa":
        return "external"
    }
    // No prior paid history (or admin-granted): only show external for free
    // RU-locale users who are deciding how to subscribe in the first place.
    if subscriptionType == "free" && isRU {
        return "external"
    }
    return "none"
}

// computeRenewalBanner returns a banner descriptor for the client to render,
// or nil if no banner should be shown. Only returned for "external" channel
// users approaching expiry — IAP users are auto-renewed by the store and
// don't need server-side reminders.
func computeRenewalBanner(channel string, expiry time.Time, lang string) map[string]interface{} {
    if channel != "external" || expiry.IsZero() {
        return nil
    }
    daysLeft := int(time.Until(expiry).Hours() / 24)
    if daysLeft > 7 || daysLeft < -1 {
        return nil
    }
    if botRenewalURL == "" {
        return nil
    }
    var title, cta string
    if strings.HasPrefix(strings.ToLower(lang), "ru") {
        cta = "Продлить"
        switch {
        case daysLeft < 0:
            title = "Подписка истекла"
        case daysLeft == 0:
            title = "Подписка истекает сегодня"
        case daysLeft == 1:
            title = "Подписка истекает завтра"
        default:
            title = fmt.Sprintf("Подписка истекает через %d дн.", daysLeft)
        }
    } else {
        cta = "Renew"
        switch {
        case daysLeft < 0:
            title = "Subscription expired"
        case daysLeft == 0:
            title = "Subscription expires today"
        case daysLeft == 1:
            title = "Subscription expires tomorrow"
        default:
            title = fmt.Sprintf("Subscription expires in %d days", daysLeft)
        }
    }
    return map[string]interface{}{
        "show":     true,
        "title":    title,
        "cta_text": cta,
        "cta_url":  botRenewalURL,
    }
}

// parseDBTime parses a timestamp string from SQLite that may have been stored
// in any of several formats — Go's default time.String() form (with nanoseconds
// + timezone), RFC3339, or the bare "YYYY-MM-DD HH:MM:SS" form.
func parseDBTime(s string) (time.Time, error) {
    formats := []string{
        "2006-01-02 15:04:05.999999999 -0700 MST",
        "2006-01-02 15:04:05.999999999Z07:00",
        time.RFC3339Nano,
        time.RFC3339,
        "2006-01-02 15:04:05",
    }
    for _, f := range formats {
        if t, err := time.Parse(f, s); err == nil {
            return t, nil
        }
    }
    return time.Time{}, fmt.Errorf("unrecognized time format: %q", s)
}

// Global database connections
var db *sql.DB
var analyticsDB *sql.DB

// appleRootPool pins App Store Server Notification verification to Apple's
// Root CA. Loaded at startup from APPLE_ROOT_CA_PATH (PEM or DER). If nil,
// verifyAppleJWS fails closed so unsigned/forged notifications are rejected.
var appleRootPool *x509.CertPool

// initAppleRootCA loads Apple's Root CA (G3) so the notification handler can
// verify the x5c certificate chain Apple embeds in every signed payload.
// Accepts either PEM or raw DER (Apple distributes AppleRootCA-G3.cer as DER).
func initAppleRootCA() {
    path := getEnv("APPLE_ROOT_CA_PATH", "./apple_root_ca_g3.pem")
    raw, err := os.ReadFile(path)
    if err != nil {
        log.Printf("⚠️ Apple Root CA not loaded from %s: %v — App Store notifications will be REJECTED until present", path, err)
        return
    }
    pool := x509.NewCertPool()
    if pool.AppendCertsFromPEM(raw) {
        appleRootPool = pool
        log.Printf("✅ Apple Root CA loaded (PEM) from %s", path)
        return
    }
    // Fall back to DER (.cer)
    cert, derErr := x509.ParseCertificate(raw)
    if derErr != nil {
        log.Printf("⚠️ Apple Root CA at %s is neither valid PEM nor DER: %v", path, derErr)
        return
    }
    pool.AddCert(cert)
    appleRootPool = pool
    log.Printf("✅ Apple Root CA loaded (DER) from %s", path)
}

// verifyAppleJWS verifies an Apple-signed JWS (compact serialization) by
// validating the embedded x5c chain up to Apple's pinned Root CA and checking
// the ES256 signature, then returns the decoded payload bytes. Used for both
// the notification envelope and the nested signedTransactionInfo.
func verifyAppleJWS(token string) ([]byte, error) {
    if appleRootPool == nil {
        return nil, fmt.Errorf("apple root CA not configured")
    }
    parts := strings.Split(token, ".")
    if len(parts) != 3 {
        return nil, fmt.Errorf("malformed JWS (%d segments)", len(parts))
    }
    headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
    if err != nil {
        return nil, fmt.Errorf("bad header base64: %w", err)
    }
    var hdr struct {
        Alg string   `json:"alg"`
        X5c []string `json:"x5c"`
    }
    if err := json.Unmarshal(headerJSON, &hdr); err != nil {
        return nil, fmt.Errorf("bad header json: %w", err)
    }
    if hdr.Alg != "ES256" {
        return nil, fmt.Errorf("unexpected alg %q", hdr.Alg)
    }
    if len(hdr.X5c) < 2 {
        return nil, fmt.Errorf("x5c chain too short (%d)", len(hdr.X5c))
    }
    // x5c entries are standard-base64 DER certs: [leaf, intermediate, (root)].
    var certs []*x509.Certificate
    for i, c := range hdr.X5c {
        der, decErr := base64.StdEncoding.DecodeString(c)
        if decErr != nil {
            return nil, fmt.Errorf("bad x5c[%d] base64: %w", i, decErr)
        }
        crt, parseErr := x509.ParseCertificate(der)
        if parseErr != nil {
            return nil, fmt.Errorf("bad x5c[%d] cert: %w", i, parseErr)
        }
        certs = append(certs, crt)
    }
    leaf := certs[0]
    intermediates := x509.NewCertPool()
    for _, c := range certs[1:] {
        intermediates.AddCert(c)
    }
    // Apple leaf certs carry a custom EKU OID, so accept any EKU; the pinned
    // Root CA in appleRootPool is what actually establishes trust.
    if _, vErr := leaf.Verify(x509.VerifyOptions{
        Roots:         appleRootPool,
        Intermediates: intermediates,
        KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
    }); vErr != nil {
        return nil, fmt.Errorf("certificate chain verification failed: %w", vErr)
    }
    pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
    if !ok {
        return nil, fmt.Errorf("leaf public key is not ECDSA")
    }
    sig, err := base64.RawURLEncoding.DecodeString(parts[2])
    if err != nil {
        return nil, fmt.Errorf("bad signature base64: %w", err)
    }
    if len(sig) != 64 {
        return nil, fmt.Errorf("unexpected ES256 signature length %d", len(sig))
    }
    rInt := new(big.Int).SetBytes(sig[:32])
    sInt := new(big.Int).SetBytes(sig[32:])
    digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
    if !ecdsa.Verify(pub, digest[:], rInt, sInt) {
        return nil, fmt.Errorf("signature verification failed")
    }
    payload, err := base64.RawURLEncoding.DecodeString(parts[1])
    if err != nil {
        return nil, fmt.Errorf("bad payload base64: %w", err)
    }
    return payload, nil
}

// productToLength maps an App Store product id to our subscription_length bucket.
func productToLength(productID string) string {
    p := strings.ToLower(productID)
    switch {
    case strings.Contains(p, "year"):
        return "yearly"
    case strings.Contains(p, "life"):
        return "lifetime"
    case strings.Contains(p, "month"):
        return "monthly"
    default:
        return "monthly"
    }
}

// emitPurchaseCompletedEvent writes a server-authoritative purchase_completed
// funnel event into analytics_events. Called by recordPurchase (client sync)
// and the Apple S2S handler (purchases the client never synced) so the funnel's
// completed count tracks real purchases regardless of client-side reliability.
func emitPurchaseCompletedEvent(deviceID, productID, store, source string) {
    if analyticsDB == nil {
        return
    }
    platform := store
    switch store {
    case "apple":
        platform = "ios"
    case "google":
        platform = "android"
    }
    props, _ := json.Marshal(map[string]string{
        "sku":    productID,
        "store":  store,
        "source": source,
    })
    if _, err := analyticsDB.Exec(
        `INSERT INTO analytics_events (device_id, event_type, event_name, properties, app_version, platform)
         VALUES (?, 'funnel', 'purchase_completed', ?, 'server', ?)`,
        deviceID, string(props), platform,
    ); err != nil {
        log.Printf("⚠️ Failed to emit server purchase_completed event: %v", err)
    }
}

// emitDeviceLimitEvent records when a login was blocked by the concurrent-device
// limit, so we can track over time how often accounts hit the cap (a signal for
// subscription sharing/resale).
func emitDeviceLimitEvent(deviceID, platform string, activeCount int) {
    if analyticsDB == nil {
        return
    }
    props, _ := json.Marshal(map[string]interface{}{
        "active_devices": activeCount,
        "max_devices":    MAX_ACTIVE_DEVICES,
    })
    if _, err := analyticsDB.Exec(
        `INSERT INTO analytics_events (device_id, event_type, event_name, properties, app_version, platform)
         VALUES (?, 'auth', 'device_limit_blocked', ?, 'server', ?)`,
        deviceID, string(props), platform,
    ); err != nil {
        log.Printf("⚠️ Failed to emit device_limit_blocked event: %v", err)
    }
}

// Initialize database
// usersDBDSN: shared connection options for users.db (server, push CLI, admin CLI).
// _txlock=immediate makes every db.Begin() a BEGIN IMMEDIATE: the transaction takes
// the write lock up front and waits on busy_timeout. With the default deferred
// BEGIN a transaction that reads first and writes later (recordPurchase:
// priorPurchaseRows then INSERT; google_reverify: SELECT then UPDATE) cannot be
// upgraded once another writer has gone ahead, and SQLite returns SQLITE_BUSY at
// once — busy_timeout does not cover the upgrade. Two identical record-purchase
// requests in the same millisecond hit exactly that (A121: 500 «database is
// locked» 17.11, 18.11, 22.11.2026).
func usersDBDSN(path string) string {
    return "file:" + path + "?_pragma=busy_timeout(5000)&_txlock=immediate"
}

func initDB() error {
    var err error
    // WAL + busy_timeout: database/sql runs a CONNECTION POOL, and without a
    // busy timeout concurrent writes fail instantly with SQLITE_BUSY — 52
    // "database is locked" errors/day across refresh, push-token, quota and
    // logging paths (verified in journal 2026-08-28). WAL lets readers run
    // alongside the single writer; busy_timeout makes contending writers
    // wait up to 5s instead of erroring. _pragma applies per new connection.
    db, err = sql.Open("sqlite", usersDBDSN("./users.db")+"&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)")
    if err != nil {
        return fmt.Errorf("failed to open database: %v", err)
    }

    // V2 SCHEMA: email as primary identity
    // IMPORTANT: Do NOT drop tables - this would delete all user data on restart!
    // Use CREATE TABLE IF NOT EXISTS to preserve existing data

    // Main users table - email is the identity
    createUsersSQL := `
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        subscription_type TEXT NOT NULL DEFAULT 'free',
        subscription_length TEXT NOT NULL DEFAULT 'monthly',
        subscription_expiry DATETIME,
        is_super INTEGER DEFAULT 0,
        current_device_id TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_users_subscription ON users(subscription_type);
    `
    _, err = db.Exec(createUsersSQL)
    if err != nil {
        return fmt.Errorf("failed to create users table: %v", err)
    }

    // Migration: add last_payment_method column (idempotent — sqlite errors if exists, we ignore)
    if _, mErr := db.Exec(`ALTER TABLE users ADD COLUMN last_payment_method TEXT`); mErr != nil {
        if !strings.Contains(mErr.Error(), "duplicate column") {
            log.Printf("ℹ️ users.last_payment_method migration note: %v", mErr)
        }
    }

    // Migration: app_account_token — the UUID the client tags Apple purchases
    // with (StoreKit appAccountToken). Stored at register/sync time so that an
    // App Store Server Notification can be attributed to this account even if
    // the purchase itself never synced through the client.
    if _, mErr := db.Exec(`ALTER TABLE users ADD COLUMN app_account_token TEXT`); mErr != nil {
        if !strings.Contains(mErr.Error(), "duplicate column") {
            log.Printf("ℹ️ users.app_account_token migration note: %v", mErr)
        }
    }
    if _, iErr := db.Exec(`CREATE INDEX IF NOT EXISTS idx_users_app_account_token ON users(app_account_token)`); iErr != nil {
        log.Printf("⚠️ users.app_account_token index migration: %v", iErr)
    }
    // Migration: first_purchase_emailed_at — set once when the C2 welcome email
    // is sent on a user's first PAID purchase, so it never sends twice.
    if _, mErr := db.Exec(`ALTER TABLE users ADD COLUMN first_purchase_emailed_at DATETIME`); mErr != nil {
        if !strings.Contains(mErr.Error(), "duplicate column") {
            log.Printf("ℹ️ users.first_purchase_emailed_at migration note: %v", mErr)
        }
    }
    // Backfill last_payment_method from latest purchase_history row per email.
    // Idempotent: only updates rows where the column is still NULL.
    if _, bErr := db.Exec(`
        UPDATE users SET last_payment_method = (
            SELECT store FROM purchase_history
             WHERE purchase_history.email = users.email
             ORDER BY purchase_date DESC LIMIT 1
        )
        WHERE last_payment_method IS NULL`); bErr != nil {
        log.Printf("⚠️ Backfill last_payment_method failed: %v", bErr)
    }
    // Paid users still NULL after the join are by definition admin-granted
    // (no purchase row exists). Tag them so the client knows no self-serve
    // renewal channel applies.
    if _, bErr := db.Exec(`
        UPDATE users SET last_payment_method = 'admin'
         WHERE subscription_type = 'paid' AND last_payment_method IS NULL`); bErr != nil {
        log.Printf("⚠️ Backfill admin-granted users failed: %v", bErr)
    }

    // Auth codes for email verification
    createAuthCodesSQL := `
    CREATE TABLE IF NOT EXISTS auth_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        code TEXT NOT NULL,
        device_id TEXT,
        expires_at DATETIME NOT NULL,
        used INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_auth_codes_email ON auth_codes(email, used);
    `
    _, err = db.Exec(createAuthCodesSQL)
    if err != nil {
        return fmt.Errorf("failed to create auth_codes table: %v", err)
    }

    // Login history for audit
    createLoginHistorySQL := `
    CREATE TABLE IF NOT EXISTS login_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        device_id TEXT,
        logged_in_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_login_history_email ON login_history(email);
    `
    _, err = db.Exec(createLoginHistorySQL)
    if err != nil {
        return fmt.Errorf("failed to create login_history table: %v", err)
    }

    // Active device sessions per email. Powers the concurrent-device limit
    // (MAX_ACTIVE_DEVICES) and the "My Devices" screen with remote logout.
    // A device is "active" while revoked = 0; logging it out (locally or from
    // another device) sets revoked = 1, after which the auth middleware rejects
    // its tokens on the next request and the device drops to free.
    createDevicesSQL := `
    CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_name TEXT,
        platform TEXT,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_email_device ON devices(email, device_id);
    CREATE INDEX IF NOT EXISTS idx_devices_email ON devices(email, revoked);
    `
    _, err = db.Exec(createDevicesSQL)
    if err != nil {
        return fmt.Errorf("failed to create devices table: %v", err)
    }

    // Migration: APNs push token per device (idempotent). Stored when the app
    // registers for remote notifications; used by the outbound push delivery
    // in push.go (/api/admin/send-push + the send-push CLI).
    if _, mErr := db.Exec(`ALTER TABLE devices ADD COLUMN push_token TEXT`); mErr != nil {
        if !strings.Contains(mErr.Error(), "duplicate column") {
            log.Printf("ℹ️ devices.push_token migration note: %v", mErr)
        }
    }
    ensureAuthLinkSchema()
    if _, mErr := db.Exec(`ALTER TABLE devices ADD COLUMN push_token_updated_at DATETIME`); mErr != nil {
        if !strings.Contains(mErr.Error(), "duplicate column") {
            log.Printf("ℹ️ devices.push_token_updated_at migration note: %v", mErr)
        }
    }

    // Device identity: the reinstall-proof anchor for the trial and the daily
    // AI quota (see identity.go). Backfills itself from users on first boot.
    if err := initIdentityTables(); err != nil {
        return err
    }

    // Purchase history
    createPurchaseHistorySQL := `
    CREATE TABLE IF NOT EXISTS purchase_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        device_id TEXT,
        product_id TEXT NOT NULL,
        transaction_id TEXT,
        purchase_date DATETIME NOT NULL,
        expiry_date DATETIME,
        subscription_type TEXT NOT NULL,
        subscription_length TEXT NOT NULL,
        store TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_purchase_email ON purchase_history(email);
    `
    _, err = db.Exec(createPurchaseHistorySQL)
    if err != nil {
        return fmt.Errorf("failed to create purchase_history table: %v", err)
    }

    // Migration: dedup legacy duplicate audit rows then guarantee uniqueness
    // on (email, transaction_id, store). Each row is meant to represent one
    // underlying purchase event; before this migration the same Apple/Google
    // receipt was re-recorded on every client re-confirmation (app launch,
    // paywall open), inflating row counts up to 67× per user. The dedup is
    // idempotent — once duplicates are gone the DELETE is a no-op.
    if _, dErr := db.Exec(`
        DELETE FROM purchase_history WHERE id NOT IN (
            SELECT MIN(id) FROM purchase_history GROUP BY email, transaction_id, store
        )`); dErr != nil {
        log.Printf("⚠️ purchase_history dedup migration: %v", dErr)
    }
    if _, iErr := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_purchase_unique
        ON purchase_history(email, transaction_id, store)`); iErr != nil {
        log.Printf("⚠️ purchase_history unique index migration: %v", iErr)
    }

    // Apple S2S: original_transaction_id ties renewals and server notifications
    // back to the initial purchase (and thus to a user). Older rows predate it.
    if _, aErr := db.Exec(`ALTER TABLE purchase_history ADD COLUMN original_transaction_id TEXT`); aErr != nil {
        if !strings.Contains(aErr.Error(), "duplicate column") {
            log.Printf("⚠️ purchase_history original_transaction_id migration: %v", aErr)
        }
    }

    // Apple App Store Server Notifications V2 — audit log + idempotency guard.
    // notification_uuid is unique so Apple's retries are processed exactly once.
    if _, nErr := db.Exec(`
        CREATE TABLE IF NOT EXISTS apple_notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            notification_uuid TEXT UNIQUE,
            notification_type TEXT,
            subtype TEXT,
            environment TEXT,
            transaction_id TEXT,
            original_transaction_id TEXT,
            product_id TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_apple_notif_otxn ON apple_notifications(original_transaction_id);
    `); nErr != nil {
        log.Printf("⚠️ apple_notifications table migration: %v", nErr)
    }
    // Offer fields (2026-09): NULL on rows recorded before this migration —
    // finance.go infers free trials for those from event timing instead.
    for _, stmt := range []string{
        `ALTER TABLE apple_notifications ADD COLUMN offer_type INTEGER`,
        `ALTER TABLE apple_notifications ADD COLUMN offer_discount_type TEXT`,
    } {
        if _, oErr := db.Exec(stmt); oErr != nil && !strings.Contains(oErr.Error(), "duplicate column") {
            log.Printf("⚠️ apple_notifications offer columns migration: %v", oErr)
        }
    }

    // T2.B partner invite hashes — short codes that map to a snapshot of
    // the inviter's birth data so the recipient app can compute a
    // compatibility chart without ever asking the inviter for the data
    // again. Stored separately from the users table because invites are
    // per-share-link, not per-account, and one user can issue many.
    createInvitesSQL := `
    CREATE TABLE IF NOT EXISTS partner_invites (
        invite_hash TEXT PRIMARY KEY,
        inviter_email TEXT NOT NULL,
        inviter_name TEXT NOT NULL,
        birth_date TEXT NOT NULL,
        birth_time TEXT NOT NULL,
        birth_latitude REAL NOT NULL,
        birth_longitude REAL NOT NULL,
        birth_place TEXT NOT NULL,
        birth_timezone TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        claimed_by_email TEXT,
        claimed_at DATETIME
    );
    CREATE INDEX IF NOT EXISTS idx_invites_inviter ON partner_invites(inviter_email);
    `
    _, err = db.Exec(createInvitesSQL)
    if err != nil {
        return fmt.Errorf("failed to create partner_invites table: %v", err)
    }

    log.Println("✅ Database initialized (email as primary identity)")
    return nil
}

// Initialize analytics database (separate from main db for analytical data)
func initAnalyticsDB() error {
    var err error
    // Same WAL + busy_timeout treatment as users.db — the api_calls /
    // guard-event writers were the loudest SQLITE_BUSY sources.
    analyticsDB, err = sql.Open("sqlite",
        "file:./analytics.db?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)")
    if err != nil {
        return fmt.Errorf("failed to open analytics database: %v", err)
    }

    // Create api_calls table to track all API usage
    createTableSQL := `
    CREATE TABLE IF NOT EXISTS api_calls (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id TEXT NOT NULL,
        call_type TEXT NOT NULL,
        model TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_api_calls_device ON api_calls(device_id);
    CREATE INDEX IF NOT EXISTS idx_api_calls_type ON api_calls(call_type);
    CREATE INDEX IF NOT EXISTS idx_api_calls_date ON api_calls(created_at);
    `

    _, err = analyticsDB.Exec(createTableSQL)
    if err != nil {
        return fmt.Errorf("failed to create api_calls table: %v", err)
    }

    // Renewal funnel: track every time the server tells a client to surface
    // an external (non-IAP) renewal CTA. Joined later against purchase_history
    // (store='yookassa') to compute exposure → conversion rate.
    _, err = analyticsDB.Exec(`
        CREATE TABLE IF NOT EXISTS renewal_impressions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            channel TEXT NOT NULL,
            days_left INTEGER,
            had_banner INTEGER DEFAULT 0,
            shown_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_renewal_email ON renewal_impressions(email);
        CREATE INDEX IF NOT EXISTS idx_renewal_shown_at ON renewal_impressions(shown_at);`)
    if err != nil {
        return fmt.Errorf("failed to create renewal_impressions table: %v", err)
    }

    // Add token columns if they don't exist (migration for existing databases)
    tokenColumnSQL := `
    ALTER TABLE api_calls ADD COLUMN prompt_tokens INTEGER DEFAULT 0;
    ALTER TABLE api_calls ADD COLUMN completion_tokens INTEGER DEFAULT 0;
    ALTER TABLE api_calls ADD COLUMN total_tokens INTEGER DEFAULT 0;
    `
    // Ignore errors - columns may already exist
    analyticsDB.Exec(tokenColumnSQL)

    // Add cached_tokens column (migration for cached input token tracking)
    analyticsDB.Exec(`ALTER TABLE api_calls ADD COLUMN cached_tokens INTEGER DEFAULT 0;`)

    // answer_id: the per-answer chain id (see ChatGPTProxyRequest.AnswerID).
    addAnswerIDColumn("api_calls")
    // A117: request/response metadata for the chat proxy rows (api_call_meta.go).
    addAPICallMetaColumns()

    // Create monthly aggregates table for historical data retention
    createMonthlyTableSQL := `
    CREATE TABLE IF NOT EXISTS api_calls_monthly (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        year_month TEXT NOT NULL,
        device_id TEXT NOT NULL,
        call_type TEXT NOT NULL,
        model TEXT,
        total_calls INTEGER DEFAULT 0,
        total_prompt_tokens INTEGER DEFAULT 0,
        total_completion_tokens INTEGER DEFAULT 0,
        total_tokens INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(year_month, device_id, call_type, model)
    );

    CREATE INDEX IF NOT EXISTS idx_monthly_date ON api_calls_monthly(year_month);
    CREATE INDEX IF NOT EXISTS idx_monthly_device ON api_calls_monthly(device_id);
    `
    _, err = analyticsDB.Exec(createMonthlyTableSQL)
    if err != nil {
        return fmt.Errorf("failed to create api_calls_monthly table: %v", err)
    }

    // Run retention cleanup on startup (async)
    go cleanupOldAnalyticsData(12) // Keep 12 months of detailed data

    // Create analytics_events table for flexible event tracking
    createEventsTableSQL := `
    CREATE TABLE IF NOT EXISTS analytics_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        event_name TEXT NOT NULL,
        properties TEXT,
        app_version TEXT,
        platform TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_events_device ON analytics_events(device_id);
    CREATE INDEX IF NOT EXISTS idx_events_type ON analytics_events(event_type);
    CREATE INDEX IF NOT EXISTS idx_events_name ON analytics_events(event_name);
    CREATE INDEX IF NOT EXISTS idx_events_date ON analytics_events(created_at);
    `

    _, err = analyticsDB.Exec(createEventsTableSQL)
    if err != nil {
        return fmt.Errorf("failed to create analytics_events table: %v", err)
    }

    // Create barnum_stats table — answer-specificity / Barnum-statement
    // telemetry, one row per interpretive AI answer. Aggregated BY FEATURE
    // (screen / chat type), not by user, for the Stellar Vault dashboard.
    //   sentences/anchored : deterministic anchor-density scan of the answer
    //   specificity        : anchored/sentences on the FINAL answer (0..1)
    //   judged             : 1 if the answer was sent to the LLM Barnum judge
    //   barnum_found       : generic sentences the judge flagged in the original
    //   barnum_after       : generic sentences remaining after the rewrite
    //   corrected          : 1 if a corrective rewrite was applied
    createBarnumTableSQL := `
    CREATE TABLE IF NOT EXISTS barnum_stats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id TEXT NOT NULL,
        feature TEXT NOT NULL,
        model TEXT,
        language TEXT,
        sentences INTEGER DEFAULT 0,
        anchored INTEGER DEFAULT 0,
        specificity REAL DEFAULT 0,
        judged INTEGER DEFAULT 0,
        barnum_found INTEGER DEFAULT 0,
        barnum_after INTEGER DEFAULT 0,
        barnum_symbolic INTEGER DEFAULT 0,
        corrected INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_barnum_feature ON barnum_stats(feature);
    CREATE INDEX IF NOT EXISTS idx_barnum_date ON barnum_stats(created_at);
    `

    _, err = analyticsDB.Exec(createBarnumTableSQL)
    if err != nil {
        return fmt.Errorf("failed to create barnum_stats table: %v", err)
    }

    // Additive column for DBs created before the is_symbolic diagnostic existed.
    // Ignore errors - column may already exist.
    analyticsDB.Exec(`ALTER TABLE barnum_stats ADD COLUMN barnum_symbolic INTEGER DEFAULT 0`)

    // ai_guard_events — one row per defensive-layer event in the app's AI
    // pipeline (the guards are fail-open on the client, so this table is the
    // only place their misses and saves become visible):
    //   kind     : event discriminator — refusal_retry, llm_error,
    //              grounding_violation, grounding_cut, barnum_rollback,
    //              barnum_screen_reject, barnum_wholetext_fallback,
    //              omission_fired, ...
    //   count    : magnitude when the event carries one (violations found,
    //              rewrites rejected); 1 for simple occurrences.
    //   detail   : short non-PII note (error class, call type) or flagged-
    //              FORM snippets for the fix-worklist (owner decision
    //              17.08.2026) — never PII, never full answer text.
    //   app_version     : client build that emitted the event — before this
    //              column the version had to be reconstructed by joining
    //              analytics_events on device_id.
    //   ruleset_version : guard/validator ruleset the client ran — the only
    //              way to tell "the model got worse" from "the validator
    //              got stricter" when rates move.
    createGuardTableSQL := `
    CREATE TABLE IF NOT EXISTS ai_guard_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id TEXT NOT NULL,
        feature TEXT NOT NULL,
        kind TEXT NOT NULL,
        model TEXT DEFAULT '',
        language TEXT DEFAULT '',
        count INTEGER DEFAULT 1,
        detail TEXT DEFAULT '',
        app_version TEXT DEFAULT '',
        ruleset_version TEXT DEFAULT '',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_guard_kind ON ai_guard_events(kind);
    CREATE INDEX IF NOT EXISTS idx_guard_feature ON ai_guard_events(feature);
    CREATE INDEX IF NOT EXISTS idx_guard_date ON ai_guard_events(created_at);
    `

    _, err = analyticsDB.Exec(createGuardTableSQL)
    if err != nil {
        return fmt.Errorf("failed to create ai_guard_events table: %v", err)
    }

    // Migration for databases created before the version columns
    // (idempotent — sqlite errors if exists, we ignore).
    for _, col := range []string{"app_version", "ruleset_version"} {
        if _, mErr := analyticsDB.Exec(`ALTER TABLE ai_guard_events ADD COLUMN ` + col + ` TEXT DEFAULT ''`); mErr != nil {
            if !strings.Contains(mErr.Error(), "duplicate column") {
                log.Printf("ℹ️ ai_guard_events.%s migration note: %v", col, mErr)
            }
        }
    }
    addAnswerIDColumn("ai_guard_events")

    log.Println("✅ Analytics database initialized successfully")
    return nil
}

// Log an API call to analytics database (without token tracking)
func logAPICall(deviceID, callType, model string) {
    logAPICallWithTokens(deviceID, callType, model, 0, 0, 0, 0)
}

// Log an API call with token usage for cost tracking
func logAPICallWithTokens(deviceID, callType, model string, promptTokens, completionTokens, totalTokens, cachedTokens int) {
    logAPICallForAnswer(deviceID, callType, model, "", promptTokens, completionTokens, totalTokens, cachedTokens)
}

// logAPICallForAnswer is logAPICallWithTokens plus the client's per-answer
// chain id (empty when the client sent none).
func logAPICallForAnswer(deviceID, callType, model, answerID string, promptTokens, completionTokens, totalTokens, cachedTokens int) {
    if analyticsDB == nil {
        return
    }
    answerID = clampAnswerID(answerID)
    go func() {
        _, err := analyticsDB.Exec(
            `INSERT INTO api_calls (device_id, call_type, model, prompt_tokens, completion_tokens, total_tokens, cached_tokens, answer_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            deviceID, callType, model, promptTokens, completionTokens, totalTokens, cachedTokens, answerID)
        if err != nil {
            log.Printf("⚠️ Failed to log API call: %v", err)
        }
    }()
}

// Insert one answer-specificity / Barnum telemetry row. Fire-and-forget,
// best-effort — mirrors logAPICallWithTokens.
func logBarnumReport(deviceID, feature, model, language string, sentences, anchored int, specificity float64, judged bool, barnumFound, barnumAfter, barnumSymbolic int, corrected bool) {
    if analyticsDB == nil {
        return
    }
    judgedInt, correctedInt := 0, 0
    if judged {
        judgedInt = 1
    }
    if corrected {
        correctedInt = 1
    }
    go func() {
        _, err := analyticsDB.Exec(
            `INSERT INTO barnum_stats (device_id, feature, model, language, sentences, anchored, specificity, judged, barnum_found, barnum_after, barnum_symbolic, corrected) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            deviceID, feature, model, language, sentences, anchored, specificity, judgedInt, barnumFound, barnumAfter, barnumSymbolic, correctedInt)
        if err != nil {
            log.Printf("⚠️ Failed to log barnum report: %v", err)
        }
    }()
}

// maxGuardDetailBytes caps ai_guard_events.detail. The client clamps to 500
// CHARS (CJK = 3 bytes each) — 2000 bytes is a safety net against oversized
// payloads, not the working limit.
const maxGuardDetailBytes = 2000

// clampDetail cuts s to at most maxGuardDetailBytes WITHOUT splitting a
// UTF-8 rune. The old byte slice (`detail[:200]`) cut CJK characters in
// half — 10 of the first 107 live snippets landed with an invalid UTF-8
// tail (triage 2026-08-28).
func clampDetail(s string) string {
    if len(s) <= maxGuardDetailBytes {
        return s
    }
    cut := maxGuardDetailBytes
    // Back off past any UTF-8 continuation bytes (0b10xxxxxx) so the cut
    // lands on a rune start.
    for cut > 0 && s[cut]&0xC0 == 0x80 {
        cut--
    }
    return s[:cut]
}

// maxAnswerIDBytes bounds the client-supplied per-answer chain id (a UUID is
// 36 bytes); anything longer is cut, never rejected.
const maxAnswerIDBytes = 64

// clampAnswerID trims a client-supplied short audit string (answer id,
// language, build, ruleset) to maxAnswerIDBytes on a UTF-8 boundary.
func clampAnswerID(s string) string {
    s = strings.TrimSpace(s)
    if len(s) <= maxAnswerIDBytes {
        return s
    }
    cut := maxAnswerIDBytes
    for cut > 0 && !utf8.RuneStart(s[cut]) {
        cut--
    }
    return s[:cut]
}

// addAnswerIDColumn adds the answer_id chain-id column (+ index) to an
// analytics table. Idempotent: "duplicate column" on an already-migrated DB is
// expected; any other failure is logged, never fatal (telemetry only).
func addAnswerIDColumn(table string) {
    if analyticsDB == nil {
        return
    }
    if _, err := analyticsDB.Exec(`ALTER TABLE ` + table + ` ADD COLUMN answer_id TEXT DEFAULT ''`); err != nil &&
        !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
        log.Printf("⚠️ %s.answer_id migration: %v", table, err)
        return
    }
    if _, err := analyticsDB.Exec(`CREATE INDEX IF NOT EXISTS idx_` + table + `_answer_id ON ` + table + `(answer_id)`); err != nil {
        log.Printf("⚠️ %s.answer_id index: %v", table, err)
    }
}

// logGuardEvent inserts one AI-guard telemetry row (see ai_guard_events).
func logGuardEvent(deviceID, feature, kind, model, language string, count int, detail, appVersion, rulesetVersion, answerID string) {
    if analyticsDB == nil {
        return
    }
    if count < 1 {
        count = 1
    }
    detail = clampDetail(detail)
    answerID = clampAnswerID(answerID)
    go func() {
        _, err := analyticsDB.Exec(
            `INSERT INTO ai_guard_events (device_id, feature, kind, model, language, count, detail, app_version, ruleset_version, answer_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            deviceID, feature, kind, model, language, count, detail, appVersion, rulesetVersion, answerID)
        if err != nil {
            log.Printf("⚠️ Failed to log guard event: %v", err)
        }
    }()
}

// Cleanup old analytics data by aggregating into monthly summaries
func cleanupOldAnalyticsData(retentionMonths int) {
    if analyticsDB == nil {
        return
    }

    cutoffDate := fmt.Sprintf("-%d months", retentionMonths)

    // First, aggregate old data into monthly table
    aggregateSQL := `
    INSERT OR REPLACE INTO api_calls_monthly (year_month, device_id, call_type, model, total_calls, total_prompt_tokens, total_completion_tokens, total_tokens)
    SELECT
        strftime('%Y-%m', created_at) as year_month,
        device_id,
        call_type,
        model,
        COUNT(*) as total_calls,
        SUM(COALESCE(prompt_tokens, 0)) as total_prompt_tokens,
        SUM(COALESCE(completion_tokens, 0)) as total_completion_tokens,
        SUM(COALESCE(total_tokens, 0)) as total_tokens
    FROM api_calls
    WHERE created_at < date('now', ?)
    GROUP BY strftime('%Y-%m', created_at), device_id, call_type, model
    ON CONFLICT(year_month, device_id, call_type, model) DO UPDATE SET
        total_calls = excluded.total_calls,
        total_prompt_tokens = excluded.total_prompt_tokens,
        total_completion_tokens = excluded.total_completion_tokens,
        total_tokens = excluded.total_tokens;
    `

    _, err := analyticsDB.Exec(aggregateSQL, cutoffDate)
    if err != nil {
        log.Printf("⚠️ Failed to aggregate old analytics data: %v", err)
        return
    }

    // Then delete the old detailed records
    deleteSQL := `DELETE FROM api_calls WHERE created_at < date('now', ?)`
    result, err := analyticsDB.Exec(deleteSQL, cutoffDate)
    if err != nil {
        log.Printf("⚠️ Failed to delete old analytics data: %v", err)
        return
    }

    rowsDeleted, _ := result.RowsAffected()
    if rowsDeleted > 0 {
        log.Printf("🧹 Analytics cleanup: aggregated and removed %d old records (older than %d months)", rowsDeleted, retentionMonths)

        // Vacuum to reclaim space
        analyticsDB.Exec("VACUUM")
    }
}

// ============================================================
// ANALYTICS EVENT TRACKING
// ============================================================

// AnalyticsEvent represents a single analytics event
type AnalyticsEvent struct {
    DeviceID   string            `json:"device_id"`
    EventType  string            `json:"event_type"`   // 'session', 'feature', 'screen', 'error', 'action'
    EventName  string            `json:"event_name"`   // 'app_launched', 'natal_chart_opened', etc.
    Properties map[string]string `json:"properties"`   // Flexible key-value pairs
    AppVersion string            `json:"app_version"`
    Platform   string            `json:"platform"`     // 'android' or 'ios'
}

// AnalyticsEventsRequest for batch event submission
type AnalyticsEventsRequest struct {
    Events []AnalyticsEvent `json:"events"`
}

// POST /api/analytics/event - Track a single analytics event
func trackAnalyticsEvent(w http.ResponseWriter, r *http.Request) {
    if analyticsDB == nil {
        http.Error(w, "Analytics not available", http.StatusServiceUnavailable)
        return
    }

    var event AnalyticsEvent
    if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
        http.Error(w, "Invalid request body", http.StatusBadRequest)
        return
    }

    // Validate required fields
    if event.DeviceID == "" || event.EventType == "" || event.EventName == "" {
        http.Error(w, "Missing required fields: device_id, event_type, event_name", http.StatusBadRequest)
        return
    }

    // Convert properties to JSON string
    propertiesJSON := ""
    if event.Properties != nil {
        if propsBytes, err := json.Marshal(event.Properties); err == nil {
            propertiesJSON = string(propsBytes)
        }
    }

    // Insert event asynchronously
    go func() {
        _, err := analyticsDB.Exec(
            `INSERT INTO analytics_events (device_id, event_type, event_name, properties, app_version, platform)
             VALUES (?, ?, ?, ?, ?, ?)`,
            event.DeviceID, event.EventType, event.EventName, propertiesJSON, event.AppVersion, event.Platform)
        if err != nil {
            log.Printf("⚠️ Failed to log analytics event: %v", err)
        }
    }()

    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(map[string]interface{}{
        "success": true,
        "message": "Event tracked",
    })
}

// POST /api/analytics/events - Track multiple analytics events (batch)
func trackAnalyticsEvents(w http.ResponseWriter, r *http.Request) {
    if analyticsDB == nil {
        http.Error(w, "Analytics not available", http.StatusServiceUnavailable)
        return
    }

    var req AnalyticsEventsRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        http.Error(w, "Invalid request body", http.StatusBadRequest)
        return
    }

    if len(req.Events) == 0 {
        http.Error(w, "No events provided", http.StatusBadRequest)
        return
    }

    // Limit batch size to prevent abuse
    if len(req.Events) > 100 {
        http.Error(w, "Maximum 100 events per batch", http.StatusBadRequest)
        return
    }

    // Insert events asynchronously
    go func() {
        tx, err := analyticsDB.Begin()
        if err != nil {
            log.Printf("⚠️ Failed to begin transaction for batch events: %v", err)
            return
        }

        stmt, err := tx.Prepare(
            `INSERT INTO analytics_events (device_id, event_type, event_name, properties, app_version, platform)
             VALUES (?, ?, ?, ?, ?, ?)`)
        if err != nil {
            tx.Rollback()
            log.Printf("⚠️ Failed to prepare statement for batch events: %v", err)
            return
        }
        defer stmt.Close()

        inserted := 0
        for _, event := range req.Events {
            if event.DeviceID == "" || event.EventType == "" || event.EventName == "" {
                continue // Skip invalid events
            }

            propertiesJSON := ""
            if event.Properties != nil {
                if propsBytes, err := json.Marshal(event.Properties); err == nil {
                    propertiesJSON = string(propsBytes)
                }
            }

            _, err := stmt.Exec(event.DeviceID, event.EventType, event.EventName, propertiesJSON, event.AppVersion, event.Platform)
            if err != nil {
                log.Printf("⚠️ Failed to insert event: %v", err)
                continue
            }
            inserted++
        }

        if err := tx.Commit(); err != nil {
            log.Printf("⚠️ Failed to commit batch events: %v", err)
            return
        }
        log.Printf("📊 Batch inserted %d analytics events", inserted)
    }()

    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(map[string]interface{}{
        "success": true,
        "message": fmt.Sprintf("Queued %d events for tracking", len(req.Events)),
    })
}

func getEnv(key, defaultValue string) string {
    if value := os.Getenv(key); value != "" {
        return value
    }
    return defaultValue
}

// Generate JWT access token
func generateAccessToken(email, deviceID, subscriptionType, subscriptionLength string) (string, error) {
    now := time.Now()
    claims := JWTClaims{
        Email:              email,
        DeviceID:           deviceID,
        SubscriptionType:   subscriptionType,
        SubscriptionLength: subscriptionLength,
        TokenType:          "access",
        RegisteredClaims: jwt.RegisteredClaims{
            ExpiresAt: jwt.NewNumericDate(now.Add(ACCESS_TOKEN_EXP)),
            IssuedAt:  jwt.NewNumericDate(now),
            NotBefore: jwt.NewNumericDate(now),
            Issuer:    "astrolog-api",
            Subject:   email, // Email is now the subject
        },
    }

    token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
    return token.SignedString([]byte(JWT_SECRET_KEY))
}

// Generate JWT refresh token
func generateRefreshToken(email, deviceID, subscriptionType, subscriptionLength string) (string, error) {
    now := time.Now()
    claims := JWTClaims{
        Email:              email,
        DeviceID:           deviceID,
        SubscriptionType:   subscriptionType,
        SubscriptionLength: subscriptionLength,
        TokenType:          "refresh",
        RegisteredClaims: jwt.RegisteredClaims{
            ExpiresAt: jwt.NewNumericDate(now.Add(REFRESH_TOKEN_EXP)),
            IssuedAt:  jwt.NewNumericDate(now),
            NotBefore: jwt.NewNumericDate(now),
            Issuer:    "astrolog-api",
            Subject:   email, // Email is now the subject
        },
    }

    token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
    return token.SignedString([]byte(JWT_SECRET_KEY))
}

// Validate and parse JWT token
func validateToken(tokenString string, expectedType string) (*JWTClaims, error) {
    token, err := jwt.ParseWithClaims(tokenString, &JWTClaims{}, func(token *jwt.Token) (interface{}, error) {
        // Validate signing method
        if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
            return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
        }
        return []byte(JWT_SECRET_KEY), nil
    })

    if err != nil {
        return nil, err
    }

    if claims, ok := token.Claims.(*JWTClaims); ok && token.Valid {
        // Validate token type
        if claims.TokenType != expectedType {
            return nil, fmt.Errorf("invalid token type: expected %s, got %s", expectedType, claims.TokenType)
        }
        return claims, nil
    }

    return nil, fmt.Errorf("invalid token")
}

// ============================================================================
// DEVICE SESSION MANAGEMENT (concurrent-device limit + remote logout)
// ============================================================================

// registerDevice records or re-activates a device session for an email.
// Passing an empty deviceName/platform preserves any value already stored
// (used by lazy registration on refresh, where no metadata is available).
func registerDevice(email, deviceID, deviceName, platform string) {
    if email == "" || deviceID == "" {
        return
    }
    res, err := db.Exec(`
        UPDATE devices SET
            revoked = 0,
            last_seen = CURRENT_TIMESTAMP,
            device_name = CASE WHEN ? != '' THEN ? ELSE device_name END,
            platform = CASE WHEN ? != '' THEN ? ELSE platform END
        WHERE email = ? AND device_id = ?`,
        deviceName, deviceName, platform, platform, email, deviceID)
    if err != nil {
        log.Printf("⚠️ registerDevice update failed for %s/%s: %v", email, deviceID, err)
        return
    }
    if n, _ := res.RowsAffected(); n == 0 {
        _, err = db.Exec(`INSERT INTO devices (email, device_id, device_name, platform, revoked)
                          VALUES (?, ?, ?, ?, 0)`,
            email, deviceID, deviceName, platform)
        if err != nil {
            log.Printf("⚠️ registerDevice insert failed for %s/%s: %v", email, deviceID, err)
        }
    }
}

// countActiveDevices returns how many non-revoked devices an email has.
func countActiveDevices(email string) int {
    var n int
    if err := db.QueryRow(`SELECT COUNT(*) FROM devices WHERE email = ? AND revoked = 0`, email).Scan(&n); err != nil {
        log.Printf("⚠️ countActiveDevices failed for %s: %v", email, err)
        return 0
    }
    return n
}

// isDeviceActive reports whether a device row exists and is NOT revoked.
func isDeviceActive(email, deviceID string) bool {
    var revoked int
    if err := db.QueryRow(`SELECT revoked FROM devices WHERE email = ? AND device_id = ?`, email, deviceID).Scan(&revoked); err != nil {
        return false // no row
    }
    return revoked == 0
}

// isDeviceRevoked reports whether an explicit revoked row exists for this device.
// Returns false when no row exists, so legacy sessions created before this
// feature shipped keep working until the user next logs in (which registers them).
func isDeviceRevoked(email, deviceID string) bool {
    var revoked int
    if err := db.QueryRow(`SELECT revoked FROM devices WHERE email = ? AND device_id = ?`, email, deviceID).Scan(&revoked); err != nil {
        return false // no row — don't lock out legacy/unregistered sessions
    }
    return revoked == 1
}

// Extract JWT token from Authorization header
func extractTokenFromHeader(r *http.Request) (string, error) {
    authHeader := r.Header.Get("Authorization")
    if authHeader == "" {
        return "", fmt.Errorf("missing authorization header")
    }

    // Expected format: "Bearer <token>"
    parts := strings.Split(authHeader, " ")
    if len(parts) != 2 || parts[0] != "Bearer" {
        return "", fmt.Errorf("invalid authorization header format")
    }

    return parts[1], nil
}

// JWT validation middleware
func jwtAuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        tokenString, err := extractTokenFromHeader(r)
        if err != nil {
            w.WriteHeader(http.StatusUnauthorized)
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": false,
                "error":   "Unauthorized: " + err.Error(),
            })
            return
        }

        claims, err := validateToken(tokenString, "access")
        if err != nil {
            w.WriteHeader(http.StatusUnauthorized)
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": false,
                "error":   "Invalid or expired token",
            })
            return
        }

        // Reject tokens from devices that have been logged out remotely
        // (via the "My Devices" screen). The device drops to free on its next call.
        if claims.Email != "" && claims.DeviceID != "" && isDeviceRevoked(claims.Email, claims.DeviceID) {
            w.WriteHeader(http.StatusUnauthorized)
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": false,
                "error":   "This device has been logged out",
                "code":    "device_revoked",
            })
            return
        }

        // Add claims to request context for use in handlers
        ctx := context.WithValue(r.Context(), "claims", claims)
        next.ServeHTTP(w, r.WithContext(ctx))
    }
}

func generateSignature(data map[string]interface{}) string {
    // Manually build sorted JSON string
    keys := make([]string, 0, len(data))
    for k := range data {
        keys = append(keys, k)
    }
    sort.Strings(keys)
    
    // Build JSON string with sorted keys
    jsonParts := make([]string, 0, len(keys))
    for _, k := range keys {
        var valueStr string
        switch v := data[k].(type) {
        case string:
            valueStr = fmt.Sprintf(`"%s":"%s"`, k, v)
        case int64:
            valueStr = fmt.Sprintf(`"%s":%d`, k, v)
        case int:
            valueStr = fmt.Sprintf(`"%s":%d`, k, v)
        case float64:
            valueStr = fmt.Sprintf(`"%s":"%v"`, k, v)
        default:
            valueStr = fmt.Sprintf(`"%s":"%v"`, k, v)
        }
        jsonParts = append(jsonParts, valueStr)
    }
    jsonStr := "{" + strings.Join(jsonParts, ",") + "}"
    
    fmt.Printf("JSON for signature (Go): %s\n", jsonStr)
    
    h := hmac.New(sha256.New, []byte(SECRET_KEY))
    h.Write([]byte(jsonStr))
    return hex.EncodeToString(h.Sum(nil))
}

func validateSignature(req AstrologRequest) bool {
    currentTime := time.Now().Unix()
    fmt.Printf("Current server time: %d, Request timestamp: %d, Diff: %d\n", 
        currentTime, req.Timestamp, currentTime - req.Timestamp)
    
    if currentTime - req.Timestamp > 300 || req.Timestamp > currentTime + 60 {
        fmt.Printf("Timestamp validation failed\n")
        return false
    }

    // Create data map without signature
    data := map[string]interface{}{
        "date":      req.Date,
        "time":      req.Time,
        "timezone":  req.Timezone,
        "longitude": req.Longitude,
        "latitude":  req.Latitude,
        "device_id": req.DeviceID,
        "timestamp": req.Timestamp,
    }
    
    // Include chart_type in signature validation if present
    if req.ChartType != "" {
        data["chart_type"] = req.ChartType
    }

    expectedSig := generateSignature(data)
    fmt.Printf("Expected sig: %s\nReceived sig: %s\n", expectedSig, req.Signature)
    
    return hmac.Equal([]byte(req.Signature), []byte(expectedSig))
}

func sanitizeDate(date string) (string, error) {
    re := regexp.MustCompile(`^(\d{1,2}) (\d{1,2}) (\d{4})$`)
    if !re.MatchString(date) {
        return "", fmt.Errorf("invalid date format")
    }

    parts := strings.Split(date, " ")
    month, _ := strconv.Atoi(parts[0])
    day, _ := strconv.Atoi(parts[1])
    year, _ := strconv.Atoi(parts[2])

    if month < 1 || month > 12 || day < 1 || day > 31 || year < 1800 || year > 2100 {
        return "", fmt.Errorf("date out of range")
    }

    return date, nil
}

func sanitizeTime(timeStr string) (string, error) {
    re := regexp.MustCompile(`^(\d{1,2}):(\d{2})$`)
    if !re.MatchString(timeStr) {
        return "", fmt.Errorf("invalid time format")
    }

    parts := strings.Split(timeStr, ":")
    hours, _ := strconv.Atoi(parts[0])
    minutes, _ := strconv.Atoi(parts[1])

    if hours < 0 || hours > 23 || minutes < 0 || minutes > 59 {
        return "", fmt.Errorf("time out of range")
    }

    return timeStr, nil
}

func sanitizeTimezone(tz string) (string, error) {
    // Real-world UTC offsets span -12:00 (Baker Island) to +14:00 (Kiribati
    // Line Islands), with fractional zones in between (Chatham +12:45, NZDT
    // +13). The old +12 cap rejected every such birth ("Invalid timezone").
    tzFloat, err := strconv.ParseFloat(tz, 64)
    if err != nil || tzFloat < -12 || tzFloat > 14 {
        return "", fmt.Errorf("invalid timezone")
    }
    return tz, nil
}

func sanitizeCoordinate(coord string, isLatitude bool) (string, error) {
    coordFloat, err := strconv.ParseFloat(coord, 64)
    if err != nil {
        return "", fmt.Errorf("invalid coordinate")
    }

    if isLatitude && (coordFloat < -90 || coordFloat > 90) {
        return "", fmt.Errorf("latitude out of range")
    }
    if !isLatitude && (coordFloat < -180 || coordFloat > 180) {
        return "", fmt.Errorf("longitude out of range")
    }

    return coord, nil
}

// astrologSem caps concurrent ./astrolog processes across ALL requests.
// Each transit-year/multi-year request spawns 30 workers; several concurrent
// requests (e.g. background month loading) used to launch hundreds of
// CPU-bound processes at once, overloading the CPU so some exceeded the
// per-call timeout and returned empty days — which the client drops, leaving
// visible gaps. A global cap keeps total processes bounded no matter how many
// requests arrive together.
//
// Sized for a 2-vCPU host: astrolog is CPU-bound, so more than ~2x cores just
// thrashes (context switches + cache misses) and makes each call SLOWER. 4 =
// 2 cores + a little overlap for process spawn / ephemeris I/O.
var astrologSem = make(chan struct{}, 4)

// runAstrolog runs the astrolog binary under the global concurrency cap, with a
// generous timeout and one retry, so a transient overload/timeout does not drop
// a day's data.
func runAstrolog(args []string) ([]byte, error) {
	astrologSem <- struct{}{}
	defer func() { <-astrologSem }()

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, "./astrolog", args...)
		cmd.Dir = "/home/ruslan/aia"
		output, err := cmd.Output()
		cancel()
		// Treat empty output as a failure too: a blank chart poisons the
		// client's transit cache exactly like a hard error would.
		if err == nil && len(strings.TrimSpace(string(output))) > 0 {
			return output, nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("astrolog returned empty output")
		}
		// Small backoff — transient failures are usually CPU/IO contention
		// under batch load, and a brief pause lets a slot free up.
		if attempt < 2 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil, lastErr
}

// astrologChartArgs builds the astrolog arguments of a birth chart from
// already-sanitized inputs. Shared by /api/astrolog and /api/chart-facts so
// both always compute the same chart (Lahiri -s 0.883208, whole signs -c 14).
// Astrolog expects timezone and longitude with inverted signs. The parse
// errors are ignored on purpose: sanitizeTimezone/sanitizeCoordinate already
// parsed the same strings successfully.
func astrologChartArgs(date, timeStr, timezone, longitude, latitude string, navamsha bool) []string {
    dateParts := strings.Split(date, " ")
    tzFloat, _ := strconv.ParseFloat(timezone, 64)
    lonFloat, _ := strconv.ParseFloat(longitude, 64)
    args := []string{
        "-qa",
        dateParts[0], dateParts[1], dateParts[2],
        timeStr,
        fmt.Sprintf("%g", -tzFloat),
        fmt.Sprintf("%g", -lonFloat),
        latitude,
    }
    if navamsha {
        // Navamsha divisional chart parameters
        return append(args, "-s", "0.883208", "-R", "8", "9", "10", "-9", "-c", "14", "-C", "-RC", "22", "31")
    }
    // Natal chart parameters (default)
    return append(args, "-s", "0.883208", "-R", "8", "9", "10", "-c", "14", "-C", "-RC", "22", "31")
}

func calculateChart(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Get claims from JWT middleware
    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(AstrologResponse{
            Success: false,
            Error:   "Unauthorized",
        })
        return
    }

    // Parse request
    var req AstrologRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        json.NewEncoder(w).Encode(AstrologResponse{
            Success: false,
            Error:   "Invalid request format",
        })
        return
    }

    // Use device_id from JWT claims (more secure than trusting request body)
    deviceID := claims.DeviceID

    // Check IP rate limit first (protects against mass-device attacks)
    clientIP := getClientIP(r)
    ipLim := ipLimiter.GetLimiter(clientIP)
    if !ipLim.Allow() {
        w.WriteHeader(http.StatusTooManyRequests)
        json.NewEncoder(w).Encode(AstrologResponse{
            Success: false,
            Error:   "Too many requests from your network. Please wait.",
        })
        return
    }

    // Check device rate limit
    limiter := deviceLimiter.GetLimiter(deviceID)
    if !limiter.Allow() {
        w.WriteHeader(http.StatusTooManyRequests)
        json.NewEncoder(w).Encode(AstrologResponse{
            Success: false,
            Error:   "Rate limit exceeded. Please try again.",
        })
        return
    }

    // Sanitize inputs
    date, err := sanitizeDate(req.Date)
    if err != nil {
        json.NewEncoder(w).Encode(AstrologResponse{
            Success: false,
            Error:   "Invalid date: " + err.Error(),
        })
        return
    }

    timeStr, err := sanitizeTime(req.Time)
    if err != nil {
        json.NewEncoder(w).Encode(AstrologResponse{
            Success: false,
            Error:   "Invalid time: " + err.Error(),
        })
        return
    }

    timezone, err := sanitizeTimezone(req.Timezone)
    if err != nil {
        json.NewEncoder(w).Encode(AstrologResponse{
            Success: false,
            Error:   "Invalid timezone: " + err.Error(),
        })
        return
    }

    longitude, err := sanitizeCoordinate(req.Longitude, false)
    if err != nil {
        json.NewEncoder(w).Encode(AstrologResponse{
            Success: false,
            Error:   "Invalid longitude: " + err.Error(),
        })
        return
    }

    latitude, err := sanitizeCoordinate(req.Latitude, true)
    if err != nil {
        json.NewEncoder(w).Encode(AstrologResponse{
            Success: false,
            Error:   "Invalid latitude: " + err.Error(),
        })
        return
    }

    // Build command
    navamsha := req.ChartType == "navamsha"
    args := astrologChartArgs(date, timeStr, timezone, longitude, latitude, navamsha)
    if navamsha {
        log.Printf("Calculating Navamsha chart")
    } else {
        log.Printf("Calculating Natal chart")
    }
    
    // Create the full command string
    fullCommand := fmt.Sprintf("./astrolog %s", strings.Join(args, " "))
    log.Printf("Executing command: %s", fullCommand)

    // Execute under the global concurrency cap (with generous timeout + retry)
    output, err := runAstrolog(args)
    if err != nil {
        json.NewEncoder(w).Encode(AstrologResponse{
            Success: false,
            Error:   "Failed to calculate chart",
        })
        return
    }

    // Process output (apply sed filters)
    // The Midh (Midheaven) line is intentionally KEPT — clients use it as
    // the natal MC longitude for the T2.1 natal-aspect notification
    // detector. Older clients that don't recognise the row simply ignore
    // it (their parser regex enumerates allowed planet keys).
    lines := strings.Split(string(output), "\n")
    var filtered []string
    for _, line := range lines {
        if !strings.HasPrefix(line, "House cusp") {
            filtered = append(filtered, line)
        }
    }

    // Log API call for analytics
    chartType := req.ChartType
    if chartType == "" {
        chartType = "natal"
    }
    logAPICall(deviceID, "astrolog", chartType)

    json.NewEncoder(w).Encode(AstrologResponse{
        Success: true,
        Data:    strings.Join(filtered, "\n"),
        Command: fullCommand,
    })
}

// TransitYearRequest for batch transit calculation
type TransitYearRequest struct {
    Year      int     `json:"year"`
    Timezone  string  `json:"timezone"`
    Longitude string  `json:"longitude"`
    Latitude  string  `json:"latitude"`
    Months    []int   `json:"months,omitempty"` // Optional: specific months (1-12) to calculate
}

// TransitYearResponse contains all transit data for a year.
//
// Completeness contract: `Success` means "the request was processed";
// `Complete` means "every requested day was computed with non-empty output".
// A partial/poisoned response (some days failed and came back empty) is
// reported with Complete=false + MissingDates so the client can refuse to
// cache it and retry, instead of freezing a truncated forecast forever.
type TransitYearResponse struct {
    Success       bool              `json:"success"`
    Year          int               `json:"year"`
    Data          map[string]string `json:"data"` // date -> chart output (empty days omitted)
    Complete      bool              `json:"complete"`
    RequestedDays int               `json:"requestedDays"`
    ReturnedDays  int               `json:"returnedDays"` // non-empty days only
    MissingDates  []string          `json:"missingDates,omitempty"`
    Error         string            `json:"error,omitempty"`
}

// TransitMultiYearRequest for multi-year batch transit calculation
type TransitMultiYearRequest struct {
    Years     []int  `json:"years"`
    Timezone  string `json:"timezone"`
    Longitude string `json:"longitude"`
    Latitude  string `json:"latitude"`
}

// TransitMultiYearResponse contains transit data for multiple years.
// Same completeness contract as TransitYearResponse: MissingByYear lists the
// days that failed per year, and Complete is true only when every requested
// day of every year was computed non-empty.
type TransitMultiYearResponse struct {
    Success       bool                         `json:"success"`
    Data          map[string]map[string]string `json:"data"` // "year" -> (date -> chart); empty days omitted
    Complete      bool                         `json:"complete"`
    RequestedDays int                          `json:"requestedDays"`
    ReturnedDays  int                          `json:"returnedDays"`
    MissingByYear map[string][]string          `json:"missingByYear,omitempty"` // "year" -> dates
    Error         string                       `json:"error,omitempty"`
}

// calculateTransitYear generates transit data for all days in a year
// This is much faster than 365 individual API calls
func calculateTransitYear(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Get claims from JWT middleware
    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(TransitYearResponse{
            Success: false,
            Error:   "Unauthorized",
        })
        return
    }

    // Parse request
    var req TransitYearRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        json.NewEncoder(w).Encode(TransitYearResponse{
            Success: false,
            Error:   "Invalid request format",
        })
        return
    }

    // Validate year (same range as individual astrolog endpoint: 1800-2100)
    if req.Year < 1800 || req.Year > 2100 {
        json.NewEncoder(w).Encode(TransitYearResponse{
            Success: false,
            Error:   "Invalid year (must be 1800-2100)",
        })
        return
    }

    // Check IP rate limit (more lenient for batch - only 2 per minute per IP)
    clientIP := getClientIP(r)
    // Use a separate rate limiter for batch requests (stricter)
    // For now, just check IP limiter - batch counts as many requests
    ipLim := ipLimiter.GetLimiter(clientIP)
    if !ipLim.Allow() {
        w.WriteHeader(http.StatusTooManyRequests)
        json.NewEncoder(w).Encode(TransitYearResponse{
            Success: false,
            Error:   "Too many requests. Please wait.",
        })
        return
    }

    // Sanitize inputs
    timezone, err := sanitizeTimezone(req.Timezone)
    if err != nil {
        json.NewEncoder(w).Encode(TransitYearResponse{
            Success: false,
            Error:   "Invalid timezone: " + err.Error(),
        })
        return
    }

    longitude, err := sanitizeCoordinate(req.Longitude, false)
    if err != nil {
        json.NewEncoder(w).Encode(TransitYearResponse{
            Success: false,
            Error:   "Invalid longitude: " + err.Error(),
        })
        return
    }

    latitude, err := sanitizeCoordinate(req.Latitude, true)
    if err != nil {
        json.NewEncoder(w).Encode(TransitYearResponse{
            Success: false,
            Error:   "Invalid latitude: " + err.Error(),
        })
        return
    }

    // Build set of months to calculate (default: all 12)
    monthsToCalc := make(map[int]bool)
    if len(req.Months) > 0 {
        for _, m := range req.Months {
            if m >= 1 && m <= 12 {
                monthsToCalc[m] = true
            }
        }
        log.Printf("[TransitYear] Starting batch calculation for year %d, months %v (user: %s)", req.Year, req.Months, claims.Email)
    } else {
        for m := 1; m <= 12; m++ {
            monthsToCalc[m] = true
        }
        log.Printf("[TransitYear] Starting batch calculation for year %d (all months) (user: %s)", req.Year, claims.Email)
    }
    startTime := time.Now()

    // Calculate all days in parallel with worker pool
    results := make(map[string]string)
    var resultsMu sync.Mutex
    var wg sync.WaitGroup

    // Determine days in year
    startDate := time.Date(req.Year, 1, 1, 0, 0, 0, 0, time.UTC)
    endDate := time.Date(req.Year, 12, 31, 0, 0, 0, 0, time.UTC)

    // Create job channel
    type job struct {
        date time.Time
    }
    jobs := make(chan job, 366)

    // Invert timezone and longitude for Astrolog
    tzFloat, _ := strconv.ParseFloat(timezone, 64)
    lonFloat, _ := strconv.ParseFloat(longitude, 64)
    invertedTz := -tzFloat
    invertedLon := -lonFloat

    // Start workers (30 parallel workers — astrolog is a fast CPU burst)
    numWorkers := 30
    for i := 0; i < numWorkers; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            for j := range jobs {
                dateStr := fmt.Sprintf("%d %d %d", j.date.Month(), j.date.Day(), j.date.Year())

                args := []string{
                    "-qa",
                    fmt.Sprintf("%d", j.date.Month()),
                    fmt.Sprintf("%d", j.date.Day()),
                    fmt.Sprintf("%d", j.date.Year()),
                    "12:00", // Noon for transit
                    fmt.Sprintf("%g", invertedTz),
                    fmt.Sprintf("%g", invertedLon),
                    latitude,
                    "-s", "0.883208", "-R", "8", "9", "10", "-c", "14", "-C", "-RC", "22", "31",
                }

                output, err := runAstrolog(args)
                if err != nil {
                    // Do NOT store an empty placeholder — a blank day looks
                    // "present" to the client and poisons its cache. Leave it
                    // absent so completeness accounting below flags it missing.
                    continue
                }

                // Filter output (mirrors the single-chart endpoint — Midh
                // is kept for parity, House cusp lines are still dropped).
                lines := strings.Split(string(output), "\n")
                var filtered []string
                for _, line := range lines {
                    if !strings.HasPrefix(line, "House cusp") {
                        filtered = append(filtered, line)
                    }
                }

                chart := strings.Join(filtered, "\n")
                if strings.TrimSpace(chart) == "" {
                    continue // treat empty chart as a failed day (see above)
                }
                resultsMu.Lock()
                results[dateStr] = chart
                resultsMu.Unlock()
            }
        }()
    }

    // Send jobs (only for selected months)
    jobCount := 0
    for d := startDate; !d.After(endDate); d = d.AddDate(0, 0, 1) {
        if monthsToCalc[int(d.Month())] {
            jobs <- job{date: d}
            jobCount++
        }
    }
    close(jobs)

    // Wait for completion
    wg.Wait()

    elapsed := time.Since(startTime)

    // Completeness accounting: every day of every requested month must be
    // present and non-empty. Any gap → Complete=false so the client refuses
    // to cache a truncated year.
    var missingDates []string
    for d := startDate; !d.After(endDate); d = d.AddDate(0, 0, 1) {
        if !monthsToCalc[int(d.Month())] {
            continue
        }
        dateStr := fmt.Sprintf("%d %d %d", d.Month(), d.Day(), d.Year())
        if v, ok := results[dateStr]; !ok || v == "" {
            missingDates = append(missingDates, dateStr)
        }
    }
    complete := len(missingDates) == 0

    log.Printf("[TransitYear] Completed year %d: %d/%d days, complete=%t (missing %d) in %v (user: %s)",
        req.Year, len(results), jobCount, complete, len(missingDates), elapsed, claims.Email)

    // Log API call
    logAPICall(claims.DeviceID, "transit-year", fmt.Sprintf("%d", req.Year))

    json.NewEncoder(w).Encode(TransitYearResponse{
        Success:       true,
        Year:          req.Year,
        Data:          results,
        Complete:      complete,
        RequestedDays: jobCount,
        ReturnedDays:  len(results),
        MissingDates:  missingDates,
    })
}

// calculateTransitMultiYear generates transit data for multiple years in one request.
// Uses 40 parallel workers to maximize throughput. Eliminates per-year HTTP round-trips.
func calculateTransitMultiYear(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(TransitMultiYearResponse{Success: false, Error: "Unauthorized"})
        return
    }

    var req TransitMultiYearRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        json.NewEncoder(w).Encode(TransitMultiYearResponse{Success: false, Error: "Invalid request format"})
        return
    }

    // Validate years (max 25 years per request)
    if len(req.Years) == 0 || len(req.Years) > 25 {
        json.NewEncoder(w).Encode(TransitMultiYearResponse{Success: false, Error: "Provide 1-25 years"})
        return
    }
    for _, y := range req.Years {
        if y < 1800 || y > 2100 {
            json.NewEncoder(w).Encode(TransitMultiYearResponse{Success: false, Error: fmt.Sprintf("Invalid year %d (must be 1800-2100)", y)})
            return
        }
    }

    // Rate limit
    clientIP := getClientIP(r)
    ipLim := ipLimiter.GetLimiter(clientIP)
    if !ipLim.Allow() {
        w.WriteHeader(http.StatusTooManyRequests)
        json.NewEncoder(w).Encode(TransitMultiYearResponse{Success: false, Error: "Too many requests. Please wait."})
        return
    }

    timezone, err := sanitizeTimezone(req.Timezone)
    if err != nil {
        json.NewEncoder(w).Encode(TransitMultiYearResponse{Success: false, Error: "Invalid timezone: " + err.Error()})
        return
    }
    longitude, err := sanitizeCoordinate(req.Longitude, false)
    if err != nil {
        json.NewEncoder(w).Encode(TransitMultiYearResponse{Success: false, Error: "Invalid longitude: " + err.Error()})
        return
    }
    latitude, err := sanitizeCoordinate(req.Latitude, true)
    if err != nil {
        json.NewEncoder(w).Encode(TransitMultiYearResponse{Success: false, Error: "Invalid latitude: " + err.Error()})
        return
    }

    log.Printf("[TransitMultiYear] Starting batch for %d years %v (user: %s)", len(req.Years), req.Years, claims.Email)
    startTime := time.Now()

    // Pre-initialize per-year result maps (string keys for JSON compatibility)
    yearResults := make(map[string]map[string]string)
    var resultsMu sync.Mutex
    for _, y := range req.Years {
        yearResults[fmt.Sprintf("%d", y)] = make(map[string]string)
    }

    // Invert timezone and longitude for Astrolog
    tzFloat, _ := strconv.ParseFloat(timezone, 64)
    lonFloat, _ := strconv.ParseFloat(longitude, 64)
    invertedTz := -tzFloat
    invertedLon := -lonFloat

    // Build ALL jobs across ALL years
    type multiJob struct {
        year int
        date time.Time
    }
    totalDays := 0
    for _, y := range req.Years {
        start := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
        end := time.Date(y, 12, 31, 0, 0, 0, 0, time.UTC)
        for d := start; !d.After(end); d = d.AddDate(0, 0, 1) {
            totalDays++
        }
    }
    jobs := make(chan multiJob, totalDays)

    // 40 workers — astrolog is a lightweight CPU burst, modern servers handle this easily
    numWorkers := 40
    var wg sync.WaitGroup
    for i := 0; i < numWorkers; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            for j := range jobs {
                dateStr := fmt.Sprintf("%d %d %d", j.date.Month(), j.date.Day(), j.date.Year())

                args := []string{
                    "-qa",
                    fmt.Sprintf("%d", j.date.Month()),
                    fmt.Sprintf("%d", j.date.Day()),
                    fmt.Sprintf("%d", j.date.Year()),
                    "12:00",
                    fmt.Sprintf("%g", invertedTz),
                    fmt.Sprintf("%g", invertedLon),
                    latitude,
                    "-s", "0.883208", "-R", "8", "9", "10", "-c", "14", "-C", "-RC", "22", "31",
                }

                output, err := runAstrolog(args)
                if err != nil {
                    // Omit failed days (no empty placeholder) — see calculateTransitYear.
                    continue
                }

                lines := strings.Split(string(output), "\n")
                var filtered []string
                for _, line := range lines {
                    if !strings.HasPrefix(line, "House cusp") {
                        filtered = append(filtered, line)
                    }
                }

                chart := strings.Join(filtered, "\n")
                if strings.TrimSpace(chart) == "" {
                    continue
                }
                resultsMu.Lock()
                yearResults[fmt.Sprintf("%d", j.year)][dateStr] = chart
                resultsMu.Unlock()
            }
        }()
    }

    // Enqueue all days across all years
    for _, y := range req.Years {
        start := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
        end := time.Date(y, 12, 31, 0, 0, 0, 0, time.UTC)
        for d := start; !d.After(end); d = d.AddDate(0, 0, 1) {
            jobs <- multiJob{year: y, date: d}
        }
    }
    close(jobs)
    wg.Wait()

    elapsed := time.Since(startTime)
    totalResults := 0
    for _, m := range yearResults {
        totalResults += len(m)
    }

    // Completeness accounting per year (multi-year always requests all 12 months).
    missingByYear := make(map[string][]string)
    for _, y := range req.Years {
        yKey := fmt.Sprintf("%d", y)
        yMap := yearResults[yKey]
        start := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
        end := time.Date(y, 12, 31, 0, 0, 0, 0, time.UTC)
        for d := start; !d.After(end); d = d.AddDate(0, 0, 1) {
            dateStr := fmt.Sprintf("%d %d %d", d.Month(), d.Day(), d.Year())
            if v, ok := yMap[dateStr]; !ok || v == "" {
                missingByYear[yKey] = append(missingByYear[yKey], dateStr)
            }
        }
    }
    complete := len(missingByYear) == 0

    log.Printf("[TransitMultiYear] Completed %d years (%d/%d days, complete=%t) in %v (user: %s)",
        len(req.Years), totalResults, totalDays, complete, elapsed, claims.Email)

    logAPICall(claims.DeviceID, "transit-multi-year", fmt.Sprintf("%v", req.Years))

    json.NewEncoder(w).Encode(TransitMultiYearResponse{
        Success:       true,
        Data:          yearResults,
        Complete:      complete,
        RequestedDays: totalDays,
        ReturnedDays:  totalResults,
        MissingByYear: missingByYear,
    })
}

// Validate signature for user registration requests
func validateUserRegisterSignature(req UserRegisterRequest) bool {
    currentTime := time.Now().Unix()

    // Check timestamp (5 min window)
    if currentTime - req.Timestamp > 300 || req.Timestamp > currentTime + 60 {
        log.Printf("User registration timestamp validation failed")
        return false
    }

    // Create data map without signature
    data := map[string]interface{}{
        "device_id":           req.DeviceID,
        "subscription_type":   req.SubscriptionType,
        "subscription_length": req.SubscriptionLength,
        "timestamp":           req.Timestamp,
    }

    expectedSig := generateSignature(data)
    return hmac.Equal([]byte(req.Signature), []byte(expectedSig))
}

// Register or update user by device ID
// Creates an anonymous user account that can be upgraded to email auth later
func registerOrUpdateUser(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Check IP rate limit for registrations (prevents mass device creation attacks)
    clientIP := getClientIP(r)
    regLim := registrationLimiter.GetLimiter(clientIP)
    if !regLim.Allow() {
        w.WriteHeader(http.StatusTooManyRequests)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Too many registration attempts. Please try again later.",
        })
        return
    }

    // Parse request
    var req struct {
        DeviceID           string `json:"device_id"`
        SubscriptionType   string `json:"subscription_type"`
        SubscriptionLength string `json:"subscription_length"`
        AppAccountToken    string `json:"app_account_token"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        log.Printf("❌ [registerOrUpdateUser] Invalid request: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid request format",
        })
        return
    }

    if req.DeviceID == "" {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Device ID is required",
        })
        return
    }

    // Default subscription values
    subscriptionType := req.SubscriptionType
    if subscriptionType == "" {
        subscriptionType = "free"
    }
    subscriptionLength := req.SubscriptionLength
    if subscriptionLength == "" {
        subscriptionLength = "monthly"
    }

    // Create anonymous email from device ID
    anonymousEmail := fmt.Sprintf("%s@device.astrolytix.app", req.DeviceID)
    log.Printf("📱 [registerOrUpdateUser] Device registration: %s", req.DeviceID)

    // Resolve which identity owns this install's trial and daily AI quota
    // (identity.go). Done here because this is the only place we still see the
    // fingerprint header and the client IP. The trial is granted at most once
    // per identity, so a reinstall no longer buys another 7 days at the trial
    // rate — it lands on the free tier instead.
    identity := resolveDeviceIdentity(req.DeviceID, r.Header.Get("X-Device-Fingerprint"), clientIP)
    grantTrialIfEligible(identity, req.DeviceID)

    // Check if user already exists
    var existingType, existingLength string
    var subscriptionExpiry sql.NullString
    err := db.QueryRow(`SELECT subscription_type, subscription_length, subscription_expiry FROM users WHERE email = ?`, anonymousEmail).
        Scan(&existingType, &existingLength, &subscriptionExpiry)

    if err == sql.ErrNoRows {
        // New device - create anonymous user
        _, err = db.Exec(`INSERT INTO users (email, subscription_type, subscription_length, current_device_id)
                          VALUES (?, ?, ?, ?)`,
            anonymousEmail, subscriptionType, subscriptionLength, req.DeviceID)
        if err != nil {
            log.Printf("❌ Failed to create anonymous user: %v", err)
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": false,
                "error":   "Failed to register device",
            })
            return
        }
        log.Printf("✅ New anonymous user created for device: %s", req.DeviceID)
    } else if err != nil {
        log.Printf("❌ Database error: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Database error",
        })
        return
    } else {
        // Existing device - use stored subscription values
        subscriptionType = existingType
        subscriptionLength = existingLength

        // Check if subscription is expired
        if subscriptionExpiry.Valid && subscriptionExpiry.String != "" {
            expiryTime, err := time.Parse("2006-01-02 15:04:05", subscriptionExpiry.String)
            if err == nil && time.Now().After(expiryTime) {
                subscriptionType = "free"
                log.Printf("⚠️ Subscription expired for device: %s", req.DeviceID)
            }
        }

        log.Printf("✅ Existing device logged in: %s (plan: %s)", req.DeviceID, subscriptionType)
    }

    // D1: referral-reward premium (only when no store subscription is active).
    if subscriptionType != "paid" {
        if _, ok := referralEntitlement(anonymousEmail, req.DeviceID); ok {
            subscriptionType = "paid"
        }
    }

    // Persist the StoreKit appAccountToken so Apple S2S notifications can be
    // attributed to this account even if a purchase never syncs via the client.
    if req.AppAccountToken != "" {
        if _, tErr := db.Exec(`UPDATE users SET app_account_token = ? WHERE email = ?`,
            req.AppAccountToken, anonymousEmail); tErr != nil {
            log.Printf("⚠️ Failed to store app_account_token for %s: %v", req.DeviceID, tErr)
        }
    }

    // Generate JWT tokens
    accessToken, err := generateAccessToken(anonymousEmail, req.DeviceID, subscriptionType, subscriptionLength)
    if err != nil {
        log.Printf("❌ Failed to generate access token: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Failed to generate token",
        })
        return
    }

    refreshToken, err := generateRefreshToken(anonymousEmail, req.DeviceID, subscriptionType, subscriptionLength)
    if err != nil {
        log.Printf("❌ Failed to generate refresh token: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Failed to generate token",
        })
        return
    }

    log.Printf("✅ Device auth successful: %s, tokens generated", req.DeviceID)

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":       true,
        "access_token":  accessToken,
        "refresh_token": refreshToken,
        "expires_in":    int64(ACCESS_TOKEN_EXP.Seconds()),
    })
}

// Legacy endpoint - redirects to registerOrUpdateUser
func registerUser(w http.ResponseWriter, r *http.Request) {
    registerOrUpdateUser(w, r)
}

// Refresh access token using refresh token
func refreshAccessToken(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Parse request
    var req TokenRefreshRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        json.NewEncoder(w).Encode(AuthTokensResponse{
            Success: false,
            Error:   "Invalid request format",
        })
        return
    }

    // Validate refresh token
    claims, err := validateToken(req.RefreshToken, "refresh")
    if err != nil {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(AuthTokensResponse{
            Success: false,
            Error:   "Invalid or expired refresh token",
        })
        return
    }

    // V2 SCHEMA: Verify user exists by EMAIL and get current subscription status
    email := claims.Email
    if email == "" {
        // Old token without email - require re-login
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(AuthTokensResponse{
            Success: false,
            Error:   "Please login again to refresh your session",
        })
        return
    }

    // Reject refresh from devices logged out remotely. A 401 here makes the
    // client clear its tokens and drop to free.
    if claims.DeviceID != "" && isDeviceRevoked(email, claims.DeviceID) {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(AuthTokensResponse{
            Success: false,
            Error:   "This device has been logged out",
        })
        return
    }

    var subscriptionType, subscriptionLength string
    var subscriptionExpiry sql.NullString
    query := `SELECT subscription_type, subscription_length, subscription_expiry FROM users WHERE email = ?`
    err = db.QueryRow(query, email).Scan(&subscriptionType, &subscriptionLength, &subscriptionExpiry)
    if err == sql.ErrNoRows {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(AuthTokensResponse{
            Success: false,
            Error:   "User not found",
        })
        return
    } else if err != nil {
        log.Printf("Database error: %v", err)
        json.NewEncoder(w).Encode(AuthTokensResponse{
            Success: false,
            Error:   "Database error",
        })
        return
    }

    // Check if subscription is expired
    if subscriptionExpiry.Valid && subscriptionExpiry.String != "" {
        expiryTime, perr := parseDBTime(subscriptionExpiry.String)
        if perr != nil {
            log.Printf("⚠️ Could not parse subscription_expiry for %s: %v (raw=%q)", email, perr, subscriptionExpiry.String)
        } else if time.Now().After(expiryTime) {
            log.Printf("⚠️ Subscription expired for %s on %s — downgrading to free", email, expiryTime.Format(time.RFC3339))
            subscriptionType = "free"
        }
    }

    // D1: referral-reward premium (only when no store subscription is active).
    if subscriptionType != "paid" {
        if _, ok := referralEntitlement(email, claims.DeviceID); ok {
            subscriptionType = "paid"
        }
    }

    // Generate new access token with current subscription status
    accessToken, err := generateAccessToken(email, claims.DeviceID, subscriptionType, subscriptionLength)
    if err != nil {
        log.Printf("Failed to generate access token: %v", err)
        json.NewEncoder(w).Encode(AuthTokensResponse{
            Success: false,
            Error:   "Failed to generate token",
        })
        return
    }

    // Optionally generate new refresh token (token rotation for better security)
    newRefreshToken, err := generateRefreshToken(email, claims.DeviceID, subscriptionType, subscriptionLength)
    if err != nil {
        log.Printf("Failed to generate refresh token: %v", err)
        json.NewEncoder(w).Encode(AuthTokensResponse{
            Success: false,
            Error:   "Failed to generate token",
        })
        return
    }

    // Lazily register the device so sessions created before this feature
    // shipped still appear in "My Devices" and count toward the limit. Skipped
    // for anonymous device-only accounts (always 1:1 device↔email).
    if !strings.HasSuffix(email, "@device.astrolytix.app") {
        registerDevice(email, claims.DeviceID, "", "")
    }

    log.Printf("🔄 Token refreshed for user: %s", email)

    // Return new tokens
    json.NewEncoder(w).Encode(AuthTokensResponse{
        Success:      true,
        AccessToken:  accessToken,
        RefreshToken: newRefreshToken,
        ExpiresIn:    int64(ACCESS_TOKEN_EXP.Seconds()),
        Message:      "Token refreshed successfully",
    })
}


// Validate signature for ChatGPT proxy requests
func validateChatGPTSignature(req ChatGPTProxyRequest) bool {
    currentTime := time.Now().Unix()

    // Check timestamp (5 min window)
    if currentTime - req.Timestamp > 300 || req.Timestamp > currentTime + 60 {
        log.Printf("ChatGPT request timestamp validation failed")
        return false
    }

    // Create data map without signature
    data := map[string]interface{}{
        "device_id": req.DeviceID,
        "timestamp": req.Timestamp,
        "model":     req.Model,
    }

    expectedSig := generateSignature(data)
    return hmac.Equal([]byte(req.Signature), []byte(expectedSig))
}

// Daily AI-call ceilings by entitlement tier. These are ABUSE caps set well
// above real usage (measured free p90≈11, paid peak≈192 calls/day), NOT
// normal-use budgets — a legitimate user should never hit them. A limit of 0
// means unlimited (super). Chosen by the owner 2026-07-21.
const (
    aiLimitFree  = 10  // free, past the 7-day trial (lowered 15→10 2026-07-27: cost cut after the July token spike; free p90≈12, so the heaviest fifth of free days feel it)
    aiLimitTrial = 40  // free, within 7 days of account creation (lowered 80→40 2026-07-27: 95% of honest trial device-days sit ≤40; the old 80 let one trial device burn ~500k tokens/day)
    aiLimitPaid  = 300 // active paid subscriber

    // aiOverheadFactor bounds ALL AI proxy calls (any call_type) at this
    // multiple of the tier limit. The primary ceiling counts only 'chatgpt'
    // rows and the tag comes from the request body, so a patched client could
    // label everything as overhead and never hit it (2026-07-27 paywall
    // review). One honest answer spawns at most ~5 calls (answer + up to 2
    // grounding fixes + claim audit + barnum stages), so legitimate traffic
    // cannot reach this ceiling.
    aiOverheadFactor = 5
)

// marathonReportMaxTokens caps the reply to a marathon day report: the tag is
// client-supplied, so a patched app labelling everything "marathon_report" gets
// short answers only, and each still counts against its normal quota.
const marathonReportMaxTokens = 900

// marathonReportModel gives the reply to a marathon day report the MODEL_SUPER
// model for every user (owner 2026-11-08: this one reply must be substantial,
// few users reach it). Only the non-streaming /api/chatgpt uses it; any other
// call keeps the entitlement decision of enforceModelForUser.
func marathonReportModel(rawCallType, model string, maxTokens int) (string, int) {
    if rawCallType != "marathon_report" {
        return model, maxTokens
    }
    if maxTokens <= 0 || maxTokens > marathonReportMaxTokens {
        maxTokens = marathonReportMaxTokens
    }
    return MODEL_SUPER, maxTokens
}

// aiOverheadCallTypes is the allowlist of overhead tags the client may put in
// a /api/chatgpt request. Anything else — including an empty tag — is treated
// as a user-visible answer ('chatgpt', fully quota-counted), so a spoofed
// label can only ever make quota accounting STRICTER, never looser.
var aiOverheadCallTypes = map[string]bool{
    "grounding_fix":   true,
    "claim_audit":     true,
    "barnum_judge":    true,
    "barnum_fix":      true,
    "barnum_point_fix": true,
    // Validation sub-calls of the external-horoscope-check chats (added
    // 2026-07-28, ships in the app AFTER this server change is deployed).
    "external_check": true,
    // Corrective "weave the lead active yogas into the horoscope" call —
    // fires only when the deterministic check finds ZERO of the directive's
    // yogas named in the reading (added 2026-08-06, owner-approved; the app
    // sends this tag AFTER this server change is deployed).
    "yoga_fix": true,
}

// normalizeAICallType clamps a client-supplied call_type to the allowlist.
func normalizeAICallType(requested string) (callType string, overhead bool) {
    if aiOverheadCallTypes[requested] {
        return requested, true
    }
    return "chatgpt", false
}

// subscriptionWindowUpdate decides what users.subscription_length/expiry
// become when a verified purchase with window `in` (nil = no expiry) arrives
// for a user whose row currently holds curLength/curExpiry.
//
// WHY: iOS re-delivers EVERY transaction of a subscription on each launch —
// the expired previous period as well as the current one — and the client
// syncs each of them through recordPurchase. Writing every incoming window
// verbatim made the LAST arrival win, so whenever the old period landed after
// the current one an active subscriber's expiry jumped back into the past and
// getUserInfo answered "free" until the next restore re-rolled the order
// (journal 2026-09-02..04: three active subscribers flipping paid→free, one
// of them shown the paywall). The window therefore only ever moves FORWARD:
// a lifetime purchase always wins, a lifetime row is never demoted, an empty
// (unknown) window is backfilled, an unreadable stored value is replaced by
// the verified one, and otherwise the later of the two dates stays. The bool
// says whether the caller should write length/expiry at all (false = keep
// the row's window, only refresh type/method).
// appleTxnIsFreeTrial reports whether a verified Apple transaction is a $0
// free-trial period (introductory / promotional / offer-code with
// offerDiscountType FREE_TRIAL). Server-authoritative: the client's is_trial
// flag is absent on restores and re-syncs after login, which recorded trial
// starts as paid purchases (welcome email + referral reward fired on day 0).
func appleTxnIsFreeTrial(txn *appleTransactionInfo) bool {
    return txn != nil && txn.OfferDiscountType == "FREE_TRIAL"
}

// subscriptionWindowActive reports whether the user's CURRENT entitlement
// window (as stored in users) is still running at now: lifetime, or an
// expiry in the future. Unparseable / empty expiry counts as inactive.
// priorPurchaseKinds says which accounts already hold a purchase_history row
// for a given store transaction (see recordPurchaseEffects).
type priorPurchaseKinds struct {
    realEmail    bool // a different deliverable account (re-login / restore onto a new account)
    placeholder  bool // the Apple S2S placeholder "apple:<otxn>" (S2S got there first)
    deviceEmail  bool // the anonymous "<device>@device.astrolytix.app" account
    lookupFailed bool // the classification is incomplete — fail closed, no side effects
}

// purchaseEffects is what recordPurchase may do beyond storing the row.
type purchaseEffects struct {
    funnelEvent   bool // purchase_completed analytics event
    firstPurchase bool // welcome email + referral reward (both self-guarded)
}

// priorPurchaseRows classifies the rows purchase_history already holds for
// this transaction. An empty transaction id (legacy clients) matches nothing.
// Any DB failure marks the result lookupFailed: a missed real-email row would
// turn a restore into a "first purchase" (welcome email + paid referral
// reward), so the caller must fail closed rather than guess.
func priorPurchaseRows(tx *sql.Tx, store, txnID string) priorPurchaseKinds {
    var k priorPurchaseKinds
    if txnID == "" {
        return k
    }
    rows, err := tx.Query(`SELECT email FROM purchase_history WHERE store = ? AND transaction_id = ?`, store, txnID)
    if err != nil {
        log.Printf("⚠️ recordPurchase: prior rows lookup failed for txn %s: %v — side effects suppressed", txnID, err)
        k.lookupFailed = true
        return k
    }
    defer rows.Close()
    for rows.Next() {
        var email string
        if sErr := rows.Scan(&email); sErr != nil {
            log.Printf("⚠️ recordPurchase: prior row scan failed for txn %s: %v — side effects suppressed", txnID, sErr)
            k.lookupFailed = true
            continue
        }
        switch {
        case strings.HasPrefix(email, "apple:"):
            k.placeholder = true
        case strings.HasSuffix(email, "@device.astrolytix.app"):
            k.deviceEmail = true
        default:
            k.realEmail = true
        }
    }
    if err := rows.Err(); err != nil {
        log.Printf("⚠️ recordPurchase: prior rows iteration failed for txn %s: %v — side effects suppressed", txnID, err)
        k.lookupFailed = true
    }
    return k
}

// recordPurchaseEffects decides the side effects of a recordPurchase call
// from whether it inserted a row and who already had the transaction:
//   - nothing inserted (same account re-confirming) → nothing;
//   - transaction known under another real email → a restore/re-attribution,
//     not a sale: no funnel event, no welcome, no referral;
//   - known only as the S2S placeholder → S2S already counted the sale, but
//     could not email or reward (no account yet): welcome + referral only;
//   - known only under the anonymous device account → the sale was counted
//     then; the welcome could not reach a device address: welcome + referral;
//   - unknown → a genuinely new purchase: everything;
//   - lookup failed → fail closed: a spurious welcome/referral is worse
//     than a missed one (the referral reward is money).
func recordPurchaseEffects(inserted bool, prior priorPurchaseKinds) purchaseEffects {
    if !inserted || prior.realEmail || prior.lookupFailed {
        return purchaseEffects{}
    }
    known := prior.placeholder || prior.deviceEmail
    return purchaseEffects{funnelEvent: !known, firstPurchase: true}
}

func subscriptionWindowActive(curLength string, curExpiry sql.NullString, now time.Time) bool {
    if curLength == "lifetime" {
        return true
    }
    if !curExpiry.Valid || strings.TrimSpace(curExpiry.String) == "" {
        return false
    }
    e := parseRenewalTS(curExpiry.String)
    if e.IsZero() {
        // users.subscription_expiry is written as time.Time.String() by the
        // sqlite driver ("2026-08-24 12:56:43 +0000 UTC"); parseRenewalTS
        // takes the first 19 chars, so this branch is a last resort.
        return false
    }
    return e.After(now)
}

func subscriptionWindowUpdate(curLength string, curExpiry sql.NullString, inLength string, in *time.Time, now time.Time) (length string, expiry *time.Time, advance bool) {
    if inLength == "lifetime" {
        return inLength, nil, true
    }
    curEmpty := !curExpiry.Valid || curExpiry.String == ""
    if curLength == "lifetime" && curEmpty {
        return curLength, nil, false
    }
    // An incoming period that has already run out never backfills a window:
    // iOS "restore" re-delivers every old receipt, and on a fresh account
    // (re-login under a new email, or after a GDPR wipe) an empty window
    // used to accept it — marking the account paid with an expiry in the
    // past and firing the first-purchase side effects (2026-09-25).
    inExpired := in != nil && !in.After(now)
    if curEmpty {
        if inExpired {
            return curLength, nil, false
        }
        return inLength, in, true
    }
    if in == nil {
        // A dated window is never replaced by "unknown".
        return curLength, nil, false
    }
    curT, err := parseDBTime(curExpiry.String)
    if err != nil {
        if inExpired {
            return curLength, nil, false
        }
        return inLength, in, true
    }
    if in.After(curT) {
        return inLength, in, true
    }
    return curLength, &curT, false
}

// entitlementNotExpired reports whether an expiry timestamp is still in the
// future; a NULL/empty value counts as valid. Use it for plan-less dates
// (referral_premium_until). A subscription_expiry goes through
// entitlementNotExpiredStrict, which knows the plan (A203 д).
// Mirrors the multi-format parsing in getUserInfo (Go stores times with tz).
func entitlementNotExpired(expiry sql.NullString) bool {
    if !expiry.Valid || expiry.String == "" {
        return true
    }
    formats := []string{
        "2006-01-02 15:04:05.999999999 -0700 MST",
        "2006-01-02 15:04:05.999999999 +0000 UTC",
        "2006-01-02 15:04:05",
        time.RFC3339,
    }
    for _, f := range formats {
        if t, err := time.Parse(f, expiry.String); err == nil {
            return time.Now().Before(t)
        }
    }
    return true // unparseable → fail open, treat as valid (matches getUserInfo)
}

// userEntitlement reads the caller's paid/super status from the DB — the single
// source of truth. The client's JWT/claims are NEVER trusted for this. Uses the
// same OR-with-device attribution as getUserInfo: a subscription may be tied to
// the anonymous device account (device_id + "@device.astrolytix.app") rather
// than the email account, so both are checked.
func userEntitlement(email, deviceID string) (paid bool, super bool) {
    check := func(id string) {
        var subType, plan string
        var expiry sql.NullString
        var isSuper int
        if err := db.QueryRow(
            `SELECT subscription_type, COALESCE(subscription_length,''), subscription_expiry, COALESCE(is_super,0) FROM users WHERE email = ?`,
            id).Scan(&subType, &plan, &expiry, &isSuper); err != nil {
            return
        }
        if isSuper == 1 {
            super = true
        }
        if subType == "paid" && entitlementNotExpiredStrict(expiry, plan) {
            paid = true
        }
    }
    check(email)
    if (!paid || !super) && deviceID != "" && !strings.HasSuffix(email, "@device.astrolytix.app") {
        check(deviceID + "@device.astrolytix.app")
    }
    return
}

// withinTrialWindow reports whether the caller is inside the server-side 7-day
// trial.
//
// The anchor is the DEVICE IDENTITY (identity.go), not users.created_at: a
// reinstall creates a new anonymous account, so anchoring on the account gave
// an unlimited supply of fresh trials at 80 AI calls/day — the same
// infinite-trial hole the client's SharedPreferences anchor had, one layer
// down. Signing up with a new email on the same device does not restart it
// either, since the grant belongs to the device, not the address.
//
// The pre-identity rule (either account younger than 7 days) is kept only for
// devices with no identity row yet, so nobody mid-trial is cut off during
// rollout.
func withinTrialWindow(email, deviceID string) bool {
    if active, known := identityTrialState(deviceID); known {
        return active
    }
    fresh := func(id string) bool {
        var ageDays sql.NullFloat64
        if err := db.QueryRow(
            `SELECT julianday('now') - julianday(created_at) FROM users WHERE email = ?`,
            id).Scan(&ageDays); err != nil {
            return false
        }
        return ageDays.Valid && ageDays.Float64 < 7.0
    }
    if fresh(email) {
        return true
    }
    if deviceID != "" && !strings.HasSuffix(email, "@device.astrolytix.app") {
        return fresh(deviceID + "@device.astrolytix.app")
    }
    return false
}

// aiDailyLimitForUser returns the per-day chatgpt ceiling for this identity and
// a short tier label for logging. A returned limit of 0 means unlimited.
func aiDailyLimitForUser(email, deviceID string) (int, string) {
    paid, super := userEntitlement(email, deviceID)
    if super {
        return 0, "super"
    }
    if paid {
        return aiLimitPaid, "paid"
    }
    if withinTrialWindow(email, deviceID) {
        return aiLimitTrial, "trial"
    }
    return aiLimitFree, "free"
}

// enforceModelForUser clamps the client-requested OpenAI model to what the
// caller's DB-backed entitlement allows. The client picks a model from the
// server-provided config (/api/user/info), but a patched APK can request
// anything — so the tier check must happen here, against the DB, not against
// whatever the app claims. Free/trial/paid may use MODEL_PREMIUM and
// MODEL_ECONOMY (the freemium design gives AI to everyone); MODEL_SUPER is
// is_super only. Unknown model strings (including legacy "o1"/"gpt-4o" from
// old clients) are clamped, not rejected, so outdated apps keep working.
func enforceModelForUser(email, deviceID, requested string) string {
    _, isSuper := userEntitlement(email, deviceID)

    if isSuper {
        switch requested {
        case MODEL_SUPER, MODEL_PREMIUM, MODEL_ECONOMY:
            return requested
        }
        log.Printf("🔒 Model %q not in config — clamped to %s (super user %s)", requested, MODEL_SUPER, email)
        return MODEL_SUPER
    }
    switch requested {
    case MODEL_PREMIUM, MODEL_ECONOMY:
        return requested
    }
    log.Printf("🔒 Model %q not allowed for non-super %s — clamped to %s", requested, email, MODEL_PREMIUM)
    return MODEL_PREMIUM
}

// Proxy ChatGPT requests (keeps API key on server)
func chatGPTProxy(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Get claims from JWT middleware
    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Unauthorized",
        })
        return
    }

    // Check if OpenAI API key is configured
    if OPENAI_API_KEY == "" {
        log.Printf("❌ OpenAI API key not configured")
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "ChatGPT service not configured on server",
        })
        return
    }

    // Parse request (gzip-aware, size-capped: chat_upload.go)
    var req ChatGPTProxyRequest
    if err := decodeAIRequest(w, r, &req); err != nil {
        if err == errAIRequestTooLarge {
            w.WriteHeader(http.StatusRequestEntityTooLarge)
        }
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Invalid request format",
        })
        return
    }

    // Use device_id from JWT claims (more secure than trusting request body)
    deviceID := claims.DeviceID
    meta := newAPICallMeta(req) // A117: what the client asked for, before any server-side change

    // Silent crisis screen on the user's own words. Never blocks or changes
    // the LLM call — on a hit the localized hotline block is prepended to the
    // normal reply below. Content is deliberately kept out of the log line.
    crisisHit, crisisLang, crisisID := detectCrisisMarker(lastUserMessage(req.Messages))
    if crisisHit {
        log.Printf("🆘 Crisis markers detected: device=%s lang=%s marker=%s", deviceID, crisisLang, crisisID)
    }

    // Server-side entitlement check: never trust the client's model choice
    req.Model = enforceModelForUser(claims.Email, deviceID, req.Model)
    req.Model, req.MaxTokens = marathonReportModel(req.CallType, req.Model, req.MaxTokens)

    // Check IP rate limit first (protects against mass-device attacks)
    clientIP := getClientIP(r)
    ipLim := ipLimiter.GetLimiter(clientIP)
    if !ipLim.Allow() {
        w.WriteHeader(http.StatusTooManyRequests)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Too many requests from your network. Please wait.",
        })
        return
    }

    // Rate limiting for ChatGPT requests per device
    limiter := deviceLimiter.GetLimiter(deviceID)
    if !limiter.Allow() {
        w.WriteHeader(http.StatusTooManyRequests)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Rate limit exceeded. Please try again.",
        })
        return
    }

    // Same request again (same device + stream_id: a retry after a lost
    // response, or the fallback after a failed stream) → the answer already
    // generated or in flight, no second model call and no quota. Before the
    // daily limit so a retry never fails on the quota its original consumes.
    // Clamp the client-supplied call tag before it can influence quota
    // accounting or the cost reports.
    callType, overhead := normalizeAICallType(req.CallType)

    replay, finishSingleFlight, releaseSingleFlight := chatGPTBufferedSingleFlight(r.Context(), deviceID, req.StreamID, callType, !overhead)
    if replay != "" {
        log.Printf("↩️ ChatGPT repeat (buffered): device=%s — replaying, no second model call", deviceID)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{Success: true, Content: replay, Guard: serverGuardPolicy})
        return
    }
    defer releaseSingleFlight()

    // A270: CLAIM_AUDIT_OFF answers the app's claim audit with an empty list
    // without calling OpenAI (claim_audit_off.go). Off by default.
    if claimAuditKilled(claimAuditOff, callType, req.CallType) {
        recordClaimAuditOff(req.Model)
        finishSingleFlight(claimAuditOffReply)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{Success: true, Content: claimAuditOffReply, Guard: serverGuardPolicy})
        return
    }

    // Daily AI ceiling by DB entitlement — the non-spoofable backstop against a
    // patched free client spamming premium AI. Counted per device from the same
    // api_calls log used for cost reporting. Returns 402 (not 429) so the client
    // treats it as terminal and does NOT retry. Counting today's already-logged
    // calls slightly under-counts a burst (logging is async) — acceptable for a
    // coarse cost cap sitting far above real usage.
    if limit, tier := aiDailyLimitForUser(claims.Email, deviceID); limit > 0 {
        // Primary ceiling: user-visible answers only. Overhead passes are our
        // own retries/audits, not the user's questions — they skip this check
        // so the day's final allowed answer still gets its correction pass.
        // Counted across every install sharing this device's identity, so
        // wiping the app does not hand out a fresh allowance (identity.go).
        if !overhead {
            used := dailyChatGPTCount(deviceID)
            if used >= limit {
                log.Printf("🚫 Daily AI limit reached: device=%s tier=%s used=%d limit=%d", deviceID, tier, used, limit)
                w.WriteHeader(http.StatusPaymentRequired)
                json.NewEncoder(w).Encode(ChatGPTProxyResponse{
                    Success: false,
                    Error:   "Daily AI limit reached. Upgrade to Pro for higher limits.",
                    Code:    "daily_limit",
                    Tier:    tier,
                    ResetAt: time.Now().UTC().AddDate(0, 0, 1).Format("2006-01-02") + "T00:00:00Z",
                })
                return
            }
        }
        // Secondary ceiling: every AI proxy call regardless of tag. This is
        // what makes the backstop hold even when the tag is spoofed — an
        // all-overhead client is capped here instead of running unlimited.
        if total := dailyAICallCount(deviceID); total >= limit*aiOverheadFactor {
            log.Printf("🚫 Daily AI total ceiling reached: device=%s tier=%s total=%d ceiling=%d (call_type=%s)",
                deviceID, tier, total, limit*aiOverheadFactor, callType)
            w.WriteHeader(http.StatusPaymentRequired)
            json.NewEncoder(w).Encode(ChatGPTProxyResponse{
                Success: false,
                Error:   "Daily AI limit reached. Upgrade to Pro for higher limits.",
                Code:    "daily_limit",
                Tier:    tier,
                ResetAt: time.Now().UTC().AddDate(0, 0, 1).Format("2006-01-02") + "T00:00:00Z",
            })
            return
        }
    }

    log.Printf("🤖 Proxying ChatGPT request for device: %s, model: %s", deviceID, req.Model)

    // Check if this is an o1 model (has different API requirements)
    isO1Model := req.Model == "o1" || strings.HasPrefix(req.Model, "o1-")

    // Process messages for o1 model (convert system messages to user messages)
    messages := withGuruChatRules(req.Messages) // A299: no-refusal rule for the Guru chat
    if isO1Model {
        processedMessages := make([]map[string]string, 0, len(messages))
        for _, msg := range messages {
            if msg["role"] == "system" {
                // o1 doesn't support system role - convert to user
                processedMessages = append(processedMessages, map[string]string{
                    "role":    "user",
                    "content": msg["content"],
                })
            } else {
                processedMessages = append(processedMessages, msg)
            }
        }
        messages = processedMessages
        log.Printf("🤖 o1 model detected - converted %d messages (system→user)", len(messages))
    }

    // A117: optional per-call-type floor for the client's max_tokens
    // (ai_token_floor.go). Off by default — then nothing here changes.
    req.MaxTokens = applyMaxTokensFloor(aiMaxTokensFloor, callType, req.CallType, req.MaxTokens)
    meta.MaxTokens = req.MaxTokens // the limit actually sent upstream (0 = none)

    // Prepare OpenAI API request
    openAIRequest := map[string]interface{}{
        "model":    req.Model,
        "messages": messages,
    }

    // o1 models don't support temperature parameter
    if req.Temperature > 0 && !isO1Model {
        openAIRequest["temperature"] = req.Temperature
    }

    // o1 models use max_completion_tokens instead of max_tokens
    if req.MaxTokens > 0 {
        if isO1Model {
            openAIRequest["max_completion_tokens"] = req.MaxTokens
        } else {
            openAIRequest["max_tokens"] = req.MaxTokens
        }
    }

    // A118: optional swap to the replacement model right before the call
    // (model_remap.go). Off by default — then nothing here changes.
    upstreamModel := applyModelRemap(modelRemap, openAIRequest, req.Model, callType, req.CallType)
    // A270: watch the call types switched 28.11 (claim_audit, highlights,
    // marathon_report) when the client asked for a model OpenAI shuts down
    // 14.01.2027 (model_watch.go) — before and after the switch. nil otherwise.
    watch := modelWatchStart(req.Model, upstreamModel, callType, req.CallType, req.Messages)
    watch.setFramed(claimAuditFramed(openAIRequest))

    requestBody, err := json.Marshal(openAIRequest)
    if err != nil {
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Failed to prepare request",
        })
        return
    }

    // Call OpenAI API (o1 models are slower, need longer timeout)
    timeout := 120 * time.Second
    if isO1Model {
        timeout = 180 * time.Second
    }
    client := &http.Client{Timeout: timeout}
    openAIReq, err := http.NewRequest("POST", "https://api.openai.com/v1/chat/completions", bytes.NewBuffer(requestBody))
    if err != nil {
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Failed to create request",
        })
        return
    }

    openAIReq.Header.Set("Content-Type", "application/json")
    openAIReq.Header.Set("Authorization", "Bearer "+OPENAI_API_KEY)

    resp, err := client.Do(openAIReq)
    if err != nil {
        watch.done("transport", "", 0, 0, 0)
        log.Printf("❌ OpenAI API error: %v", err)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Failed to connect to ChatGPT",
        })
        return
    }
    defer resp.Body.Close()

    body, err := io.ReadAll(resp.Body)
    if err != nil {
        watch.done("read", "", 0, 0, 0)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Failed to read response",
        })
        return
    }

    if resp.StatusCode != 200 {
        watch.done(fmt.Sprintf("http_%d", resp.StatusCode), "", 0, 0, 0)
        log.Printf("❌ OpenAI API error status %d: %s", resp.StatusCode, string(body))
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   fmt.Sprintf("ChatGPT API error: %d", resp.StatusCode),
        })
        return
    }

    // Parse OpenAI response
    var openAIResp map[string]interface{}
    if err := json.Unmarshal(body, &openAIResp); err != nil {
        watch.done("bad_response", "", 0, 0, 0)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Failed to parse response",
        })
        return
    }

    // Extract content from response
    choices, ok := openAIResp["choices"].([]interface{})
    if !ok || len(choices) == 0 {
        watch.done("bad_response", "", 0, 0, 0)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Invalid response format",
        })
        return
    }

    firstChoice, ok := choices[0].(map[string]interface{})
    if !ok {
        watch.done("bad_response", "", 0, 0, 0)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Invalid choice format",
        })
        return
    }

    message, ok := firstChoice["message"].(map[string]interface{})
    if !ok {
        watch.done("bad_response", "", 0, 0, 0)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Invalid message format",
        })
        return
    }

    content, ok := message["content"].(string)
    if !ok {
        watch.done("bad_response", "", 0, 0, 0)
        json.NewEncoder(w).Encode(ChatGPTProxyResponse{
            Success: false,
            Error:   "Invalid content format",
        })
        return
    }
    meta.FinishReason, _ = firstChoice["finish_reason"].(string)
    // A270: give the app's validator a position twin for every sign it would
    // otherwise skip (claim_audit_split.go). Fail-open; any model.
    // The shadow row keeps the model's own claim list, before any twins.
    claimAuditModelReply := content
    if claimAuditSplit && isClaimAuditCall(callType, req.CallType) {
        modelReply := content
        var added int
        content, added = splitClaimAuditReply(content)
        watch.setSplit(added, modelReply)
    }

    // Extract token usage from response
    var promptTokens, completionTokens, totalTokens, cachedTokens int
    if usage, ok := openAIResp["usage"].(map[string]interface{}); ok {
        if pt, ok := usage["prompt_tokens"].(float64); ok {
            promptTokens = int(pt)
        }
        if ct, ok := usage["completion_tokens"].(float64); ok {
            completionTokens = int(ct)
        }
        if tt, ok := usage["total_tokens"].(float64); ok {
            totalTokens = int(tt)
        }
        // Extract cached input tokens for accurate cost estimation
        if ptd, ok := usage["prompt_tokens_details"].(map[string]interface{}); ok {
            if ct, ok := ptd["cached_tokens"].(float64); ok {
                cachedTokens = int(ct)
            }
        }
    }

    log.Printf("✅ ChatGPT request successful, response length: %d, tokens: %d prompt (%d cached) + %d completion = %d total",
        len(content), promptTokens, cachedTokens, completionTokens, totalTokens)

    // Log API call with token usage for analytics. callType was normalized
    // against the allowlist before the quota checks — overhead passes
    // (grounding_fix / claim_audit / barnum_*) stay separable in the usage
    // reports, unknown client-supplied tags have been clamped to "chatgpt".
    logAPICallWithMeta(deviceID, callType, upstreamModel, req.AnswerID, promptTokens, completionTokens, totalTokens, cachedTokens, meta)
    watch.setMeta(meta.FinishReason, openAIResp["usage"])
    watch.done("ok", content, promptTokens, completionTokens, cachedTokens)

    // A270: shadow mode — keep the claim list for offline review, give the app
    // an empty one so the answer ships untouched (claim_audit_shadow.go).
    if claimAuditShadowed(claimAuditShadow, claimAuditOff, callType, req.CallType) {
        recordClaimAuditShadow(claimAuditShadowRow{answerID: req.AnswerID, clientModel: req.Model, upstreamModel: upstreamModel,
            finishReason: meta.FinishReason, promptTokens: promptTokens, completionTokens: completionTokens,
            input: lastUserMessage(req.Messages), reply: claimAuditModelReply})
        content = claimAuditOffReply
    }

    // Crisis screen hit: hand the hotline block to the user ABOVE the normal
    // answer, as ordinary message text — old clients render it with no change.
    if crisisHit {
        content = crisisNotice(crisisLang) + "\n\n———\n\n" + content
    }
    finishSingleFlight(content) // a repeat of this request gets this answer

    // Return success response
    json.NewEncoder(w).Encode(ChatGPTProxyResponse{
        Success: true,
        Content: content,
        Guard:   serverGuardPolicy,
    })
}

// Get user subscription info by EMAIL (v2 schema)
func getUserInfo(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Get claims from JWT middleware
    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    // Use EMAIL from JWT claims as primary identity (v2 schema)
    email := claims.Email
    if email == "" {
        // Fallback for old tokens that might not have email
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Please login again to refresh your session",
        })
        return
    }

    var subscriptionType, subscriptionLength string
    var createdAt, updatedAt string
    var subscriptionExpiry sql.NullString
    var isSuper int
    var currentDeviceID sql.NullString
    var lastPaymentMethod sql.NullString

    query := `SELECT subscription_type, subscription_length, subscription_expiry, created_at, updated_at, COALESCE(is_super, 0), current_device_id, last_payment_method
              FROM users WHERE email = ?`

    err := db.QueryRow(query, email).Scan(&subscriptionType, &subscriptionLength, &subscriptionExpiry, &createdAt, &updatedAt, &isSuper, &currentDeviceID, &lastPaymentMethod)
    if err == sql.ErrNoRows {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "User not found",
        })
        return
    } else if err != nil {
        log.Printf("Database error: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Database error",
        })
        return
    }

    // Check if subscription is expired
    effectiveSubType := subscriptionType
    if subscriptionExpiry.Valid && subscriptionExpiry.String != "" {
        // Try multiple date formats (Go stores with timezone info)
        var expiryTime time.Time
        var err error
        formats := []string{
            "2006-01-02 15:04:05.999999999 -0700 MST",
            "2006-01-02 15:04:05.999999999 +0000 UTC",
            "2006-01-02 15:04:05",
            time.RFC3339,
        }
        for _, format := range formats {
            expiryTime, err = time.Parse(format, subscriptionExpiry.String)
            if err == nil {
                break
            }
        }
        if err == nil && time.Now().After(expiryTime) {
            effectiveSubType = "free" // Subscription expired
        }
    }
    if effectiveSubType == "paid" && expiryMissingForPlan(subscriptionExpiry, subscriptionLength) {
        effectiveSubType = "free" // A203 д: no window on a non-lifetime plan = not paid
    }

    // OR-with-device entitlement (email is optional by design). An IAP
    // subscription is attributed to whichever identity (email or the anonymous
    // device account) was active at purchase time. If the email account isn't
    // paid, honor an active subscription on the SAME device so the user keeps
    // access without being forced to log in by email. The same OR runs at JWT
    // issuance in verifyAuthCode. Server stays the single source of truth: an
    // expired device subscription is treated as free here too.
    if effectiveSubType != "paid" && claims.DeviceID != "" && !strings.HasSuffix(email, "@device.astrolytix.app") {
        var dType, dLength string
        var dExpiry, dPay sql.NullString
        if e := db.QueryRow(`SELECT subscription_type, subscription_length, subscription_expiry, last_payment_method
            FROM users WHERE email = ?`, claims.DeviceID+"@device.astrolytix.app").
            Scan(&dType, &dLength, &dExpiry, &dPay); e == nil && dType == "paid" {
            devActive := !expiryMissingForPlan(dExpiry, dLength) // A203 д
            if dExpiry.Valid && dExpiry.String != "" {
                if t, perr := parseDBTime(dExpiry.String); perr == nil && time.Now().After(t) {
                    devActive = false
                }
            }
            if devActive {
                effectiveSubType = "paid"
                subscriptionLength = dLength
                subscriptionExpiry = dExpiry
                lastPaymentMethod = dPay
                log.Printf("🔗 [getUserInfo] %s entitled via device account %s", email, claims.DeviceID)
            }
        }
    }

    // D1: referral-reward premium. Consulted ONLY when no store subscription
    // is active, so a paying period always runs first and queued reward days
    // wait (they activate lazily inside referralEntitlement). See referral.go.
    if effectiveSubType != "paid" {
        if until, ok := referralEntitlement(email, claims.DeviceID); ok {
            effectiveSubType = "paid"
            subscriptionExpiry = sql.NullString{String: until.UTC().Format("2006-01-02 15:04:05"), Valid: true}
            log.Printf("🎁 [getUserInfo] %s entitled via referral reward until %v", email, until)
        }
    }

    log.Printf("📊 [getUserInfo] email=%s, db_type=%s, effective_type=%s, expiry=%s",
        email, subscriptionType, effectiveSubType, subscriptionExpiry.String)

    // Renewal channel & external-payment surfacing.
    // The client must NOT decide whether to show external (non-IAP) renewal —
    // the server is the only authority. Apple/Google policy violation risk.
    isRU := isRURequest(r)
    renewalChannel := computeRenewalChannel(lastPaymentMethod.String, effectiveSubType, isRU)
    var renewalURL interface{} = nil
    if renewalChannel == "external" && botRenewalURL != "" {
        renewalURL = botRenewalURL
    }
    var renewalBanner interface{} = nil
    var bannerDaysLeft int = -999
    if renewalChannel == "external" && subscriptionExpiry.Valid {
        if expT, perr := parseDBTime(subscriptionExpiry.String); perr == nil {
            if b := computeRenewalBanner(renewalChannel, expT, r.Header.Get("Accept-Language")); b != nil {
                renewalBanner = b
                bannerDaysLeft = int(time.Until(expT).Hours() / 24)
            }
        }
    }

    // Log every external impression once per day per email (funnel analytics).
    // Idempotent-ish via the WHERE NOT EXISTS guard. Apple/Google channels
    // are not logged (no funnel to analyze — store handles renewal).
    if renewalChannel == "external" && analyticsDB != nil {
        had := 0
        if renewalBanner != nil {
            had = 1
        }
        analyticsDB.Exec(`
            INSERT INTO renewal_impressions (email, channel, days_left, had_banner)
            SELECT ?, ?, ?, ?
            WHERE NOT EXISTS (
                SELECT 1 FROM renewal_impressions
                 WHERE email = ?
                   AND date(shown_at) = date('now')
            )`, email, renewalChannel, bannerDaysLeft, had, email)
    }

    // Login hint for RU device-only free users who can't use Apple/Google payment.
    // Text lives only on the server — never compiled into the app binary.
    var loginHint interface{} = nil
    isDeviceOnly := strings.HasSuffix(email, "@device.astrolytix.app")
    if isRU && isDeviceOnly && effectiveSubType == "free" {
        loginHint = "Проблемы с оплатой? Войдите по email для альтернативных способов"
    }

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":              true,
        "email":                email,
        "device_id":            currentDeviceID.String, // For backward compatibility
        "subscription_type":    effectiveSubType,
        "subscription_length":  subscriptionLength,
        "subscription_expiry":  subscriptionExpiry.String,
        "is_super":             isSuper == 1,
        "created_at":           createdAt,
        "updated_at":           updatedAt,
        "model_super":          MODEL_SUPER,
        "model_premium":        MODEL_PREMIUM,
        "model_economy":        MODEL_ECONOMY,
        "last_payment_method":  lastPaymentMethod.String,
        "renewal_channel":      renewalChannel,
        "renewal_url":          renewalURL,
        "renewal_banner":       renewalBanner,
        "login_hint":           loginHint,
    })
}

// ============================================
// GOOGLE PLAY IN-APP PURCHASE VERIFICATION
// ============================================

// GooglePlayCredentials holds service account credentials
type GooglePlayCredentials struct {
    Type                    string `json:"type"`
    ProjectID               string `json:"project_id"`
    PrivateKeyID            string `json:"private_key_id"`
    PrivateKey              string `json:"private_key"`
    ClientEmail             string `json:"client_email"`
    ClientID                string `json:"client_id"`
    AuthURI                 string `json:"auth_uri"`
    TokenURI                string `json:"token_uri"`
    AuthProviderX509CertURL string `json:"auth_provider_x509_cert_url"`
    ClientX509CertURL       string `json:"client_x509_cert_url"`
}

// GooglePlayPurchaseResponse is the response from Google Play API
type GooglePlayPurchaseResponse struct {
    // For subscriptions
    Kind                        string `json:"kind"`
    StartTimeMillis             string `json:"startTimeMillis"`
    ExpiryTimeMillis            string `json:"expiryTimeMillis"`
    AutoRenewing                bool   `json:"autoRenewing"`
    PriceCurrencyCode           string `json:"priceCurrencyCode"`
    PriceAmountMicros           string `json:"priceAmountMicros"`
    PaymentState                int    `json:"paymentState"` // 0=pending, 1=received, 2=free trial, 3=deferred
    CancelReason                int    `json:"cancelReason"`
    OrderID                     string `json:"orderId"`
    AcknowledgementState        int    `json:"acknowledgementState"` // 0=not acknowledged, 1=acknowledged
    // For one-time products
    PurchaseState               int    `json:"purchaseState"` // 0=purchased, 1=canceled, 2=pending
    ConsumptionState            int    `json:"consumptionState"` // 0=not consumed, 1=consumed
    PurchaseTimeMillis          string `json:"purchaseTimeMillis"`
    // Error fields
    Error                       *GooglePlayError `json:"error,omitempty"`
}

type GooglePlayError struct {
    Code    int    `json:"code"`
    Message string `json:"message"`
    Status  string `json:"status"`
}

var googlePlayAccessToken string
var googlePlayTokenExpiry time.Time
var googlePlayCredentials *GooglePlayCredentials
var googlePlayTokenMutex sync.Mutex

// loadGooglePlayCredentials loads the service account credentials from file
func loadGooglePlayCredentials() error {
    if GOOGLE_PLAY_CREDENTIALS_FILE == "" {
        return fmt.Errorf("GOOGLE_PLAY_CREDENTIALS_FILE not set")
    }

    data, err := os.ReadFile(GOOGLE_PLAY_CREDENTIALS_FILE)
    if err != nil {
        return fmt.Errorf("failed to read credentials file: %v", err)
    }

    googlePlayCredentials = &GooglePlayCredentials{}
    if err := json.Unmarshal(data, googlePlayCredentials); err != nil {
        return fmt.Errorf("failed to parse credentials: %v", err)
    }

    log.Println("✅ Google Play credentials loaded")
    return nil
}

// getGooglePlayAccessToken gets a valid OAuth2 access token for Google Play API
func getGooglePlayAccessToken() (string, error) {
    googlePlayTokenMutex.Lock()
    defer googlePlayTokenMutex.Unlock()

    // Return cached token if still valid
    if googlePlayAccessToken != "" && time.Now().Before(googlePlayTokenExpiry.Add(-5*time.Minute)) {
        return googlePlayAccessToken, nil
    }

    if googlePlayCredentials == nil {
        if err := loadGooglePlayCredentials(); err != nil {
            return "", err
        }
    }

    // Create JWT for service account
    now := time.Now()
    claims := jwt.MapClaims{
        "iss":   googlePlayCredentials.ClientEmail,
        "scope": "https://www.googleapis.com/auth/androidpublisher",
        "aud":   "https://oauth2.googleapis.com/token",
        "iat":   now.Unix(),
        "exp":   now.Add(time.Hour).Unix(),
    }

    // Parse private key
    token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)

    // Parse PEM private key
    privateKey, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(googlePlayCredentials.PrivateKey))
    if err != nil {
        return "", fmt.Errorf("failed to parse private key: %v", err)
    }

    signedJWT, err := token.SignedString(privateKey)
    if err != nil {
        return "", fmt.Errorf("failed to sign JWT: %v", err)
    }

    // Exchange JWT for access token
    resp, err := http.PostForm("https://oauth2.googleapis.com/token", map[string][]string{
        "grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
        "assertion":  {signedJWT},
    })
    if err != nil {
        return "", fmt.Errorf("token exchange failed: %v", err)
    }
    defer resp.Body.Close()

    var tokenResp struct {
        AccessToken string `json:"access_token"`
        ExpiresIn   int    `json:"expires_in"`
        TokenType   string `json:"token_type"`
    }

    if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
        return "", fmt.Errorf("failed to decode token response: %v", err)
    }

    if tokenResp.AccessToken == "" {
        body, _ := io.ReadAll(resp.Body)
        return "", fmt.Errorf("no access token in response: %s", string(body))
    }

    googlePlayAccessToken = tokenResp.AccessToken
    googlePlayTokenExpiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)

    log.Println("✅ Google Play access token refreshed")
    return googlePlayAccessToken, nil
}

// verifyGooglePlayPurchase verifies a purchase with Google Play API
// Returns (isValid, expiryTime, error)
func verifyGooglePlayPurchase(productID, purchaseToken string, isSubscription bool) (bool, *time.Time, error) {
    if !GOOGLE_PLAY_VERIFY_PURCHASES {
        log.Println("⚠️ Google Play verification disabled, skipping verification")
        return true, nil, nil
    }

    accessToken, err := getGooglePlayAccessToken()
    if err != nil {
        return false, nil, fmt.Errorf("failed to get access token: %v", err)
    }

    var apiURL string
    if isSubscription {
        apiURL = fmt.Sprintf(
            "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/%s/purchases/subscriptions/%s/tokens/%s",
            GOOGLE_PLAY_PACKAGE_NAME, productID, purchaseToken,
        )
    } else {
        // One-time purchase (lifetime)
        apiURL = fmt.Sprintf(
            "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/%s/purchases/products/%s/tokens/%s",
            GOOGLE_PLAY_PACKAGE_NAME, productID, purchaseToken,
        )
    }

    req, err := http.NewRequest("GET", apiURL, nil)
    if err != nil {
        return false, nil, err
    }
    req.Header.Set("Authorization", "Bearer "+accessToken)

    client := &http.Client{Timeout: 10 * time.Second}
    resp, err := client.Do(req)
    if err != nil {
        return false, nil, fmt.Errorf("API request failed: %v", err)
    }
    defer resp.Body.Close()

    body, _ := io.ReadAll(resp.Body)
    log.Printf("🔍 Google Play API response (%d): %s", resp.StatusCode, string(body))

    if resp.StatusCode != 200 {
        // 400/404/410 mean Google does not recognize the token — a forged or
        // revoked purchase, NOT an outage — and return (false, nil) outright
        // (Lucky Patcher-style fake tokens once slipped through here, see
        // purchase_history cleanup 2026-07-21). 401/403 = our own credentials
        // problem, 5xx = Google outage — those return an error, which
        // recordPurchase ALSO fails closed on (503, retryable: the client's
        // sync queue re-sends later). Nothing is granted unverified.
        if resp.StatusCode == 400 || resp.StatusCode == 404 || resp.StatusCode == 410 {
            log.Printf("❌ Google Play rejected purchase token (%d) — treating as invalid", resp.StatusCode)
            return false, nil, nil
        }
        return false, nil, fmt.Errorf("Google Play API error: %s", string(body))
    }

    var purchaseResp GooglePlayPurchaseResponse
    if err := json.Unmarshal(body, &purchaseResp); err != nil {
        return false, nil, fmt.Errorf("failed to parse response: %v", err)
    }

    if isSubscription {
        // For subscriptions, check payment state
        // PaymentState: 0=pending, 1=received, 2=free trial, 3=deferred
        if purchaseResp.PaymentState != 1 && purchaseResp.PaymentState != 2 {
            log.Printf("⚠️ Subscription payment not received, state: %d", purchaseResp.PaymentState)
            return false, nil, nil
        }

        // Parse expiry time
        if purchaseResp.ExpiryTimeMillis != "" {
            expiryMillis, _ := strconv.ParseInt(purchaseResp.ExpiryTimeMillis, 10, 64)
            expiryTime := time.Unix(0, expiryMillis*int64(time.Millisecond))
            if time.Now().After(expiryTime) {
                log.Printf("⚠️ Subscription expired at %v", expiryTime)
                return false, &expiryTime, nil
            }
            log.Printf("✅ Subscription valid until %v", expiryTime)
            return true, &expiryTime, nil
        }
    } else {
        // For one-time products, check purchase state
        // PurchaseState: 0=purchased, 1=canceled, 2=pending
        if purchaseResp.PurchaseState != 0 {
            log.Printf("⚠️ One-time purchase not valid, state: %d", purchaseResp.PurchaseState)
            return false, nil, nil
        }
        log.Println("✅ One-time purchase verified")
        return true, nil, nil
    }

    return true, nil, nil
}

// ---------------------------------------------------------------------------
// Apple App Store Server Notifications V2
//
// Apple POSTs {"signedPayload": "<JWS>"} to our endpoint for every subscription
// lifecycle event. This is the source of truth for purchases — it fires even
// when the client never synced (bad network, app killed, user never reopened
// the app), closing the gap where real Apple sales were missing from our DB.
// ---------------------------------------------------------------------------

type appleNotificationBody struct {
    SignedPayload string `json:"signedPayload"`
}

type appleNotificationPayload struct {
    NotificationType string `json:"notificationType"`
    Subtype          string `json:"subtype"`
    NotificationUUID string `json:"notificationUUID"`
    Version          string `json:"version"`
    Data             struct {
        BundleID              string `json:"bundleId"`
        Environment           string `json:"environment"`
        SignedTransactionInfo string `json:"signedTransactionInfo"`
        SignedRenewalInfo     string `json:"signedRenewalInfo"`
    } `json:"data"`
}

type appleTransactionInfo struct {
    TransactionID         string `json:"transactionId"`
    OriginalTransactionID string `json:"originalTransactionId"`
    BundleID              string `json:"bundleId"` // which app this transaction belongs to
    ProductID             string `json:"productId"`
    PurchaseDate          int64  `json:"purchaseDate"`         // epoch milliseconds
    OriginalPurchaseDate  int64  `json:"originalPurchaseDate"` // epoch milliseconds (subscription start)
    ExpiresDate           int64  `json:"expiresDate"`          // epoch milliseconds
    Type                  string `json:"type"`            // e.g. "Auto-Renewable Subscription"
    AppAccountToken       string `json:"appAccountToken"` // set by client if it tags purchases
    InAppOwnershipType    string `json:"inAppOwnershipType"`
    Storefront            string `json:"storefront"`
    // Offer applied to this transaction: offerType 1 = introductory offer,
    // 2 = promotional, 3 = offer code (0/absent = none); offerDiscountType is
    // FREE_TRIAL / PAY_AS_YOU_GO / PAY_UP_FRONT. A FREE_TRIAL start is a $0
    // charge — the finance report must not count it as revenue.
    OfferType         int    `json:"offerType"`
    OfferDiscountType string `json:"offerDiscountType"`
}

// appleBundleIDWant is the bundle id all Apple-signed material must belong to.
// Apple's signature only proves "Apple signed this for SOME app" — without the
// bundle check a valid signed transaction/notification from ANOTHER app (whose
// owner can mint them at will, with any product id they like) would pass.
func appleBundleIDWant() string {
    return getEnv("APPLE_BUNDLE_ID", "com.astrolytix.app")
}

// isCompactJWS reports whether s looks like a JWS compact serialization
// (header.payload.signature). StoreKit 2 clients send the transaction JWS as
// the purchase token; legacy StoreKit 1 clients send a base64 PKCS7 receipt,
// which contains no dots.
func isCompactJWS(s string) bool {
    return strings.Count(s, ".") == 2 && !strings.ContainsAny(s, " \t\r\n")
}

// checkAppleTransactionClaims cross-checks a decoded (already
// signature-verified) transaction against what the client claims to have
// bought. Pure function so the rules are unit-testable.
func checkAppleTransactionClaims(txn *appleTransactionInfo, claimedProductID, wantBundle string) error {
    if txn.BundleID != wantBundle {
        return fmt.Errorf("transaction bundleId %q is not %q", txn.BundleID, wantBundle)
    }
    if txn.ProductID == "" || txn.ProductID != claimedProductID {
        return fmt.Errorf("productId mismatch: token has %q, client claims %q", txn.ProductID, claimedProductID)
    }
    if txn.TransactionID == "" {
        return fmt.Errorf("transaction has no transactionId")
    }
    return nil
}

// verifyApplePurchaseToken verifies a StoreKit 2 transaction JWS sent by the
// client (signature chain to Apple's Root CA, then bundle/product claims) and
// returns the decoded transaction. Sandbox transactions verify with the same
// chain and are deliberately accepted — TestFlight and App Review purchases
// must grant entitlement.
func verifyApplePurchaseToken(token, claimedProductID string) (*appleTransactionInfo, error) {
    payload, err := verifyAppleJWS(token)
    if err != nil {
        return nil, err
    }
    var txn appleTransactionInfo
    if err := json.Unmarshal(payload, &txn); err != nil {
        return nil, fmt.Errorf("transaction payload parse failed: %w", err)
    }
    if err := checkAppleTransactionClaims(&txn, claimedProductID, appleBundleIDWant()); err != nil {
        return nil, err
    }
    return &txn, nil
}

// appleCorroboratedExpiry checks whether an Apple transaction id is already
// known to us from a VERIFIED source (the S2S webhook or backfill insert rows
// with signature-checked data — including unattributed 'apple:%' placeholders).
// Legacy StoreKit 1 clients send an opaque receipt we cannot check offline, so
// their purchases are granted only when Apple's own notification has already
// told us the transaction is real. Returns (known, expiry from that record).
func appleCorroboratedExpiry(txnID string) (bool, *time.Time) {
    if txnID == "" {
        return false, nil
    }
    var expiry sql.NullTime
    err := db.QueryRow(`SELECT expiry_date FROM purchase_history
                        WHERE store='apple' AND (transaction_id = ? OR original_transaction_id = ?)
                        ORDER BY id LIMIT 1`, txnID, txnID).Scan(&expiry)
    if err == sql.ErrNoRows {
        return false, nil
    }
    if err != nil {
        // Fails closed (caller refuses retryably), but a DB fault deferring a
        // legitimate purchase must be visible, not silent.
        log.Printf("⚠️ appleCorroboratedExpiry: lookup failed for txn %s: %v", txnID, err)
        return false, nil
    }
    if expiry.Valid {
        e := expiry.Time
        return true, &e
    }
    return true, nil
}

// appleEmailForToken returns the account email whose stored StoreKit
// appAccountToken matches the one in the notification, or "" if none.
func appleEmailForToken(token string) string {
    if token == "" {
        return ""
    }
    var email string
    db.QueryRow(`SELECT email FROM users WHERE app_account_token = ? LIMIT 1`, token).Scan(&email)
    return email
}

// appleEmailForOriginalTxn returns the real (non-placeholder) account email tied
// to an Apple original_transaction_id, or "" if we can't attribute it yet.
func appleEmailForOriginalTxn(originalTxnID string) string {
    if originalTxnID == "" {
        return ""
    }
    var email string
    db.QueryRow(`SELECT email FROM purchase_history
                 WHERE store='apple' AND email NOT LIKE 'apple:%'
                   AND (transaction_id = ? OR original_transaction_id = ?)
                 ORDER BY id LIMIT 1`,
        originalTxnID, originalTxnID).Scan(&email)
    return email
}

// appleAttributeEmail resolves a transaction to a real account email, trying the
// appAccountToken first (works even for purchases the client never synced), then
// falling back to matching the original transaction id.
func appleAttributeEmail(txn *appleTransactionInfo) string {
    if email := appleEmailForToken(txn.AppAccountToken); email != "" {
        return email
    }
    if email := appleEmailForOriginalTxn(txn.OriginalTransactionID); email != "" {
        return email
    }
    // A203 (25.11.2026): old clients synced a renewal/restore transaction id and no original id, so the
    // original lookup above missed them and DID_RENEW/EXPIRED never reached users. Match this exact transaction.
    return appleEmailForOriginalTxn(txn.TransactionID)
}

// upsertAppleTransaction records a new Apple purchase in purchase_history if we
// haven't seen the transaction yet, attributing it to a user when possible and
// otherwise storing a clearly-marked placeholder so the sale is never lost.
func upsertAppleTransaction(txn *appleTransactionInfo, deviceHint string) {
    if txn == nil || txn.TransactionID == "" {
        return
    }

    // Dedup by transaction id across any email — the client may already have
    // synced this exact transaction via /api/user/purchases.
    var existing int
    db.QueryRow(`SELECT COUNT(*) FROM purchase_history WHERE store='apple' AND transaction_id = ?`,
        txn.TransactionID).Scan(&existing)
    if existing > 0 {
        return
    }

    length := productToLength(txn.ProductID)
    purchaseDate := time.UnixMilli(txn.PurchaseDate)
    var expiry *time.Time
    if txn.ExpiresDate > 0 {
        e := time.UnixMilli(txn.ExpiresDate)
        expiry = &e
    }

    email := appleAttributeEmail(txn)
    attributed := email != ""
    if !attributed {
        email = "apple:" + txn.OriginalTransactionID
    }

    // is_trial lives in the referral migration (referral.go) — make sure the
    // column exists before the first S2S insert after a fresh deploy.
    ensureReferralSchema()
    isTrialInt := 0
    if appleTxnIsFreeTrial(txn) {
        isTrialInt = 1
    }
    if _, err := db.Exec(`INSERT OR IGNORE INTO purchase_history
        (email, device_id, product_id, transaction_id, original_transaction_id, purchase_date, expiry_date, subscription_type, subscription_length, store, is_trial)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'apple', ?)`,
        email, deviceHint, txn.ProductID, txn.TransactionID, txn.OriginalTransactionID,
        purchaseDate, expiry, "paid", length, isTrialInt); err != nil {
        log.Printf("⚠️ [apple S2S] purchase_history insert failed: %v", err)
        return
    }
    log.Printf("🍎 [apple S2S] purchase recorded: product=%s txn=%s attributed=%v trial=%v", txn.ProductID, txn.TransactionID, attributed, isTrialInt == 1)

    // Catch purchases the client never synced in the in-app funnel too.
    emitPurchaseCompletedEvent(deviceHint, txn.ProductID, "apple", "server_apple_s2s")

    if attributed {
        // Forward-only window, same rule as recordPurchase: S2S can replay an
        // older transaction of the chain too.
        var curLength string
        var curExpiry sql.NullString
        windowKnown := true
        if qErr := db.QueryRow(`SELECT COALESCE(subscription_length, ''), subscription_expiry FROM users WHERE email = ?`, email).
            Scan(&curLength, &curExpiry); qErr != nil && qErr != sql.ErrNoRows {
            log.Printf("⚠️ [apple S2S] current window lookup failed for %s: %v", email, qErr)
            windowKnown = false
        }
        newLength, newExpiry, advance := subscriptionWindowUpdate(curLength, curExpiry, length, expiry, time.Now())
        if !windowKnown {
            newLength, newExpiry, advance = curLength, nil, false
        }
        var uErr error
        if advance {
            _, uErr = db.Exec(`UPDATE users SET subscription_type='paid', subscription_length=?,
                subscription_expiry=?, last_payment_method='apple', updated_at=CURRENT_TIMESTAMP WHERE email=?`,
                newLength, newExpiry, email)
        } else {
            log.Printf("⏭ [apple S2S] expiry kept (current=%q newer than incoming=%v) email=%s", curExpiry.String, expiry, email)
            _, uErr = db.Exec(`UPDATE users SET subscription_type='paid', last_payment_method='apple',
                updated_at=CURRENT_TIMESTAMP WHERE email=?`, email)
        }
        if uErr != nil {
            log.Printf("⚠️ [apple S2S] user subscription update failed: %v", uErr)
        }
    }
}

// applyAppleRenewal extends the subscription window on DID_RENEW. We don't add a
// purchase_history row for renewals (those rows mean *new* conversions), we just
// keep the user's expiry current.
func applyAppleRenewal(txn *appleTransactionInfo) {
    if txn == nil || txn.OriginalTransactionID == "" || txn.ExpiresDate == 0 {
        return
    }
    expiry := time.UnixMilli(txn.ExpiresDate)

    // Known subscriber → just keep the expiry window current.
    if email := appleAttributeEmail(txn); email != "" {
        if _, err := db.Exec(`UPDATE users SET subscription_type='paid', subscription_length=?,
            subscription_expiry=?, last_payment_method='apple', updated_at=CURRENT_TIMESTAMP WHERE email=?`,
            productToLength(txn.ProductID), expiry, email); err != nil {
            log.Printf("⚠️ [apple S2S] renewal update failed: %v", err)
            return
        }
        log.Printf("🍎 [apple S2S] renewal applied: email=%s until=%v", email, expiry)
        // C2: a DID_RENEW is a real paid charge — this is the first-paid moment
        // for trial users (whose initial SUBSCRIBED was a free trial and was
        // suppressed). The guard makes it fire only once, so ordinary monthly
        // renewals after the welcome email do nothing.
        maybeSendFirstPurchaseEmail(email)
        // D1: DID_RENEW is also the first REAL charge for Apple trial users —
        // the moment the 1-month referral reward becomes due. Guarded
        // exactly-once in referral.go, so ordinary renewals do nothing.
        maybeGrantReferralPaidReward(email, "")
        return
    }

    // Unknown subscription renewing — a previously-invisible subscriber whose
    // original purchase predates this webhook and never synced through the
    // client. Record a ONE-TIME discovery placeholder so the subscriber is
    // counted; dedup by original_transaction_id so monthly renewals don't each
    // add a row. recordPurchase later removes the placeholder if the client
    // finally syncs, and token attribution can claim it once the app updates.
    var seen int
    db.QueryRow(`SELECT COUNT(*) FROM purchase_history
                 WHERE store='apple' AND (original_transaction_id = ? OR transaction_id = ?)`,
        txn.OriginalTransactionID, txn.OriginalTransactionID).Scan(&seen)
    if seen > 0 {
        return
    }
    startMillis := txn.OriginalPurchaseDate
    if startMillis == 0 {
        startMillis = txn.PurchaseDate
    }
    if _, err := db.Exec(`INSERT OR IGNORE INTO purchase_history
        (email, device_id, product_id, transaction_id, original_transaction_id, purchase_date, expiry_date, subscription_type, subscription_length, store)
        VALUES (?, 'apple_s2s_renewal', ?, ?, ?, ?, ?, 'paid', ?, 'apple')`,
        "apple:"+txn.OriginalTransactionID, txn.ProductID, txn.TransactionID, txn.OriginalTransactionID,
        time.UnixMilli(startMillis), &expiry, productToLength(txn.ProductID)); err != nil {
        log.Printf("⚠️ [apple S2S] renewal discovery insert failed: %v", err)
        return
    }
    log.Printf("🍎 [apple S2S] discovered previously-invisible subscription via renewal: otxn=%s product=%s", txn.OriginalTransactionID, txn.ProductID)
}

// applyAppleRevoke downgrades a user when a subscription ends, is refunded, or
// is revoked. Only acts on transactions we can attribute to a real account.
func applyAppleRevoke(txn *appleTransactionInfo, reason string) {
    if txn == nil || txn.OriginalTransactionID == "" {
        return
    }
    email := appleAttributeEmail(txn)
    if email == "" {
        return
    }
    if _, err := db.Exec(`UPDATE users SET subscription_type='free',
        updated_at=CURRENT_TIMESTAMP WHERE email=?`, email); err != nil {
        log.Printf("⚠️ [apple S2S] revoke (%s) update failed: %v", reason, err)
        return
    }
    log.Printf("🍎 [apple S2S] subscription ended (%s): email=%s", reason, email)
}

// recordAppleNotificationIfNew logs the notification for audit and returns false
// if this notificationUUID was already processed (Apple retries on non-2xx).
func recordAppleNotificationIfNew(note *appleNotificationPayload, txn *appleTransactionInfo) bool {
    // offer_discount_type stays NULL when Apple sent no offer, so "no offer"
    // (new rows, empty string → NULL) and "unknown" (pre-migration rows) both
    // read as NULL and offer_type disambiguates: 0 = known no-offer.
    var offerDiscount interface{}
    if txn.OfferDiscountType != "" {
        offerDiscount = txn.OfferDiscountType
    }
    res, err := db.Exec(`INSERT OR IGNORE INTO apple_notifications
        (notification_uuid, notification_type, subtype, environment, transaction_id, original_transaction_id, product_id,
         offer_type, offer_discount_type)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        note.NotificationUUID, note.NotificationType, note.Subtype, note.Data.Environment,
        txn.TransactionID, txn.OriginalTransactionID, txn.ProductID,
        txn.OfferType, offerDiscount)
    if err != nil {
        log.Printf("⚠️ apple_notifications insert: %v", err)
        return true // process anyway rather than silently drop
    }
    n, _ := res.RowsAffected()
    return n == 1
}

// POST /api/apple/notifications - App Store Server Notifications V2 webhook
func appleServerNotification(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    var body appleNotificationBody
    if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.SignedPayload == "" {
        w.WriteHeader(http.StatusBadRequest)
        w.Write([]byte(`{"success":false,"error":"invalid body"}`))
        return
    }

    payload, err := verifyAppleJWS(body.SignedPayload)
    if err != nil {
        log.Printf("❌ [apple S2S] envelope signature verification failed: %v", err)
        w.WriteHeader(http.StatusUnauthorized)
        w.Write([]byte(`{"success":false,"error":"signature verification failed"}`))
        return
    }

    var note appleNotificationPayload
    if err := json.Unmarshal(payload, &note); err != nil {
        log.Printf("❌ [apple S2S] payload parse failed: %v", err)
        w.WriteHeader(http.StatusBadRequest)
        w.Write([]byte(`{"success":false}`))
        return
    }

    var txn appleTransactionInfo
    if note.Data.SignedTransactionInfo != "" {
        txnPayload, tErr := verifyAppleJWS(note.Data.SignedTransactionInfo)
        if tErr != nil {
            log.Printf("❌ [apple S2S] transaction signature verification failed: %v", tErr)
            w.WriteHeader(http.StatusUnauthorized)
            w.Write([]byte(`{"success":false}`))
            return
        }
        if jErr := json.Unmarshal(txnPayload, &txn); jErr != nil {
            log.Printf("❌ [apple S2S] transaction parse failed: %v", jErr)
        }
    }

    log.Printf("🍎 [apple S2S] type=%s subtype=%s env=%s product=%s txn=%s otxn=%s",
        note.NotificationType, note.Subtype, note.Data.Environment, txn.ProductID, txn.TransactionID, txn.OriginalTransactionID)

    if !processAppleNotification(&note, &txn) {
        log.Printf("🍎 [apple S2S] duplicate notification %s ignored", note.NotificationUUID)
        w.WriteHeader(http.StatusOK)
        w.Write([]byte(`{"success":true,"duplicate":true}`))
        return
    }

    // Always 200 on a verified notification so Apple stops retrying.
    w.WriteHeader(http.StatusOK)
    w.Write([]byte(`{"success":true}`))
}

// appleNotificationBundleOK gates S2S processing on the notification's
// bundleId. Apple's signature proves the payload is Apple-signed for SOME
// app — any developer can mint valid signed notifications for their own app
// (with product ids named like ours) and replay them here, attributing the
// entitlement via an appAccountToken they control. A non-matching bundleId is
// therefore rejected outright. An EMPTY bundleId is allowed: TEST
// notifications and some minimal payload shapes omit it, and an attacker
// cannot blank the field on a real transaction notification.
func appleNotificationBundleOK(bundleID string) bool {
    return bundleID == "" || bundleID == appleBundleIDWant()
}

// processAppleNotification applies a verified notification's effects exactly
// once (idempotent on notificationUUID). Returns false if it was already
// processed. Shared by the live webhook and the one-time backfill so both paths
// behave identically.
func processAppleNotification(note *appleNotificationPayload, txn *appleTransactionInfo) bool {
    if !appleNotificationBundleOK(note.Data.BundleID) {
        log.Printf("❌ [apple S2S] foreign bundleId %q (type=%s txn=%s) — ignored", note.Data.BundleID, note.NotificationType, txn.TransactionID)
        return true // handled: no effects, no audit row, caller responds 200 and Apple stops retrying
    }
    if !recordAppleNotificationIfNew(note, txn) {
        return false
    }
    const deviceHint = "apple_s2s"
    // A203: every signed transaction with an expiresDate keeps users.subscription_expiry (forward-only) and
    // purchase_history.original_transaction_id current, whatever the notification type. Runs before the
    // type-specific effects so they can attribute through the backfilled original id.
    applyAppleExpiryFromNotification(note.NotificationType, txn)
    switch note.NotificationType {
    case "SUBSCRIBED", "OFFER_REDEEMED":
        upsertAppleTransaction(txn, deviceHint)
    case "DID_RENEW":
        applyAppleRenewal(txn)
    case "EXPIRED", "GRACE_PERIOD_EXPIRED", "REFUND", "REVOKE":
        applyAppleRevoke(txn, note.NotificationType)
    case "TEST":
        log.Printf("🍎 [apple S2S] TEST notification received OK")
    default:
        log.Printf("🍎 [apple S2S] unhandled type %s (logged only)", note.NotificationType)
    }
    return true
}

// ---------------------------------------------------------------------------
// One-time backfill via the App Store Server API.
//
// The webhook only catches events from when its URL was configured onward. To
// recover purchases/renewals from before that (and any the App Store failed to
// deliver), we call Get Notification History — Apple replays up to 180 days of
// signed notifications — and run each through the same processing path.
// Authenticated with an In-App Purchase API key (.p8), configured via env.
// ---------------------------------------------------------------------------

type appStoreAPIConfig struct {
    KeyID    string
    IssuerID string
    BundleID string
    KeyPath  string
}

func loadAppStoreAPIConfig() (appStoreAPIConfig, error) {
    c := appStoreAPIConfig{
        KeyID:    getEnv("APPLE_INAPP_KEY_ID", ""),
        IssuerID: getEnv("APPLE_INAPP_ISSUER_ID", ""),
        BundleID: getEnv("APPLE_BUNDLE_ID", "com.astrolytix.app"),
        KeyPath:  getEnv("APPLE_INAPP_KEY_PATH", "./appstore_inapp_key.p8"),
    }
    if c.KeyID == "" || c.IssuerID == "" {
        return c, fmt.Errorf("APPLE_INAPP_KEY_ID and APPLE_INAPP_ISSUER_ID must be set")
    }
    return c, nil
}

// mintAppStoreAPIToken signs a short-lived ES256 JWT for the App Store Server API.
func mintAppStoreAPIToken(cfg appStoreAPIConfig) (string, error) {
    raw, err := os.ReadFile(cfg.KeyPath)
    if err != nil {
        return "", fmt.Errorf("read key %s: %w", cfg.KeyPath, err)
    }
    block, _ := pem.Decode(raw)
    if block == nil {
        return "", fmt.Errorf("key %s is not valid PEM", cfg.KeyPath)
    }
    parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
    if err != nil {
        return "", fmt.Errorf("parse PKCS8 key: %w", err)
    }
    ecKey, ok := parsed.(*ecdsa.PrivateKey)
    if !ok {
        return "", fmt.Errorf("key is not an ECDSA private key")
    }
    now := time.Now()
    token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
        "iss": cfg.IssuerID,
        "iat": now.Unix(),
        "exp": now.Add(10 * time.Minute).Unix(),
        "aud": "appstoreconnect-v1",
        "bid": cfg.BundleID,
    })
    token.Header["kid"] = cfg.KeyID
    return token.SignedString(ecKey)
}

type notificationHistoryResponse struct {
    NotificationHistory []struct {
        SignedPayload string `json:"signedPayload"`
    } `json:"notificationHistory"`
    HasMore         bool   `json:"hasMore"`
    PaginationToken string `json:"paginationToken"`
}

func appStoreAPIBaseURL(sandbox bool) string {
    if sandbox {
        return "https://api.storekit-sandbox.itunes.apple.com"
    }
    return "https://api.storekit.itunes.apple.com"
}

// runAppStoreBackfill pulls up to 180 days of notification history and replays
// each entry through processAppleNotification (idempotent, so safe to re-run).
func runAppStoreBackfill(sandbox bool) (processed, skipped, errCount int, err error) {
    if appleRootPool == nil {
        return 0, 0, 0, fmt.Errorf("apple root CA not loaded; cannot verify history payloads")
    }
    cfg, cErr := loadAppStoreAPIConfig()
    if cErr != nil {
        return 0, 0, 0, cErr
    }
    jwtToken, tErr := mintAppStoreAPIToken(cfg)
    if tErr != nil {
        return 0, 0, 0, tErr
    }
    base := appStoreAPIBaseURL(sandbox)
    endMs := time.Now().UnixMilli()
    startMs := time.Now().Add(-179 * 24 * time.Hour).UnixMilli()
    bodyJSON, _ := json.Marshal(map[string]int64{"startDate": startMs, "endDate": endMs})

    client := &http.Client{Timeout: 30 * time.Second}
    paginationToken := ""
    for page := 0; page < 200; page++ { // safety cap
        reqURL := base + "/inApps/v1/notifications/history"
        if paginationToken != "" {
            reqURL += "?paginationToken=" + url.QueryEscape(paginationToken)
        }
        httpReq, _ := http.NewRequest("POST", reqURL, bytes.NewReader(bodyJSON))
        httpReq.Header.Set("Authorization", "Bearer "+jwtToken)
        httpReq.Header.Set("Content-Type", "application/json")
        resp, hErr := client.Do(httpReq)
        if hErr != nil {
            return processed, skipped, errCount, fmt.Errorf("history request: %w", hErr)
        }
        respBody, _ := io.ReadAll(resp.Body)
        resp.Body.Close()
        if resp.StatusCode != http.StatusOK {
            return processed, skipped, errCount, fmt.Errorf("history API status %d: %s", resp.StatusCode, string(respBody))
        }
        var hist notificationHistoryResponse
        if jErr := json.Unmarshal(respBody, &hist); jErr != nil {
            return processed, skipped, errCount, fmt.Errorf("parse history: %w", jErr)
        }
        for _, item := range hist.NotificationHistory {
            payload, vErr := verifyAppleJWS(item.SignedPayload)
            if vErr != nil {
                log.Printf("⚠️ [apple backfill] payload verify failed: %v", vErr)
                errCount++
                continue
            }
            var note appleNotificationPayload
            if json.Unmarshal(payload, &note) != nil {
                errCount++
                continue
            }
            var txn appleTransactionInfo
            if note.Data.SignedTransactionInfo != "" {
                if tp, e := verifyAppleJWS(note.Data.SignedTransactionInfo); e == nil {
                    json.Unmarshal(tp, &txn)
                }
            }
            if processAppleNotification(&note, &txn) {
                processed++
            } else {
                skipped++
            }
        }
        if !hist.HasMore || hist.PaginationToken == "" {
            break
        }
        paginationToken = hist.PaginationToken
    }
    return processed, skipped, errCount, nil
}

// POST /api/admin/appstore-backfill - admin-triggered one-time history replay
func appleBackfillHandler(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")
    var req struct {
        AdminSecret string `json:"admin_secret"`
        Sandbox     bool   `json:"sandbox"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "invalid body"})
        return
    }
    if ADMIN_SECRET_KEY == "" || req.AdminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "unauthorized"})
        return
    }
    log.Printf("🍎 [apple backfill] starting (sandbox=%v)", req.Sandbox)
    processed, skipped, errs, err := runAppStoreBackfill(req.Sandbox)
    if err != nil {
        log.Printf("❌ [apple backfill] %v", err)
        w.WriteHeader(http.StatusInternalServerError)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": err.Error()})
        return
    }
    log.Printf("✅ [apple backfill] done: processed=%d duplicates_skipped=%d errors=%d", processed, skipped, errs)
    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":            true,
        "processed":          processed,
        "duplicates_skipped": skipped,
        "errors":             errs,
    })
}

// Record a purchase in the purchase history
func recordPurchase(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Get claims from JWT middleware
    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    deviceID := claims.DeviceID
    email := claims.Email // Get email from JWT (includes anonymous device emails)

    var req RecordPurchaseRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid request body",
        })
        return
    }

    // Validate required fields
    if req.ProductID == "" || req.Store == "" {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "product_id and store are required",
        })
        return
    }

    // Parse purchase date (use current time if not provided)
    purchaseDate := time.Now()
    if req.PurchaseDate != "" {
        parsed, err := time.Parse(time.RFC3339, req.PurchaseDate)
        if err == nil {
            purchaseDate = parsed
        }
    }

    // Parse expiry date (optional)
    var expiryDate *time.Time
    if req.ExpiryDate != "" {
        parsed, err := time.Parse(time.RFC3339, req.ExpiryDate)
        if err == nil {
            expiryDate = &parsed
        }
    }

    // Only real store purchases come through this endpoint. yookassa/admin
    // entitlements are granted by their own server-side flows — accepting the
    // store name from the client here would let anyone mint a subscription
    // with a plain authenticated POST.
    if req.Store != "apple" && req.Store != "google" {
        log.Printf("❌ recordPurchase: rejected store %q from device %s", req.Store, deviceID)
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "unsupported store",
        })
        return
    }

    // The transaction id used for dedup/history. For a verified Apple JWS the
    // token's own transaction id wins over whatever the client claimed.
    authoritativeTxnID := req.TransactionID

    // Verify Google Play purchase if enabled and it's a Google purchase
    if req.Store == "google" && req.PurchaseToken != "" {
        // Determine if it's a subscription or one-time purchase
        isSubscription := req.SubscriptionLength == "monthly" || req.SubscriptionLength == "yearly"

        isValid, verifiedExpiry, err := verifyGooglePlayPurchase(req.ProductID, req.PurchaseToken, isSubscription)
        if err != nil {
            // Fail CLOSED (rules/server.md: a fail-open verification here has
            // already been exploited once). 5xx/credential/network problems
            // are retryable: the client keeps the purchase in its sync queue
            // and re-sends on next launch, and the Play RTDN pipeline can
            // grant independently. No entitlement on an unverified claim.
            log.Printf("❌ Google Play verification unavailable, refusing unverified purchase: %v", err)
            w.WriteHeader(http.StatusServiceUnavailable)
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": false,
                "error":   "Purchase verification temporarily unavailable, will retry",
            })
            return
        } else if !isValid {
            log.Printf("❌ Google Play purchase verification failed for product %s", req.ProductID)
            w.WriteHeader(http.StatusBadRequest)
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": false,
                "error":   "Purchase verification failed",
            })
            return
        } else if verifiedExpiry != nil {
            // Use the verified expiry time from Google
            log.Printf("✅ Using verified expiry from Google: %v", verifiedExpiry)
            expiryDate = verifiedExpiry
        }
    } else if req.Store == "google" && req.PurchaseToken == "" {
        // Fail CLOSED (A203, 25.11.2026): a Google claim without a purchase token cannot be verified, and this
        // branch used to fall through and grant 'paid' with the client's own expiry. Last used 06.2026.
        log.Printf("❌ Google purchase without token refused (device %s, product %s)", deviceID, req.ProductID)
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Purchase verification failed",
        })
        return
    }

    // Verify Apple purchase. StoreKit 2 clients (the shipping app) send the
    // transaction JWS as purchase_token — verifiable offline against Apple's
    // Root CA, exactly like S2S notifications. Until now this path trusted
    // the client completely: any authenticated user could claim an Apple
    // purchase (with a 100-year expiry) and be granted entitlement.
    if req.Store == "apple" {
        if isCompactJWS(req.PurchaseToken) {
            txn, vErr := verifyApplePurchaseToken(req.PurchaseToken, req.ProductID)
            if vErr != nil {
                log.Printf("❌ Apple purchase token verification failed (device %s, product %s): %v", deviceID, req.ProductID, vErr)
                w.WriteHeader(http.StatusBadRequest)
                json.NewEncoder(w).Encode(map[string]interface{}{
                    "success": false,
                    "error":   "Purchase verification failed",
                })
                return
            }
            authoritativeTxnID = txn.TransactionID
            // Entitlement window comes from the verified transaction, never
            // from the client. Lifetime (non-subscription) transactions carry
            // no expiresDate → NULL = never expires, which is correct.
            expiryDate = nil
            if txn.ExpiresDate > 0 {
                e := time.UnixMilli(txn.ExpiresDate)
                expiryDate = &e
            }
            log.Printf("✅ Apple JWS verified: txn=%s product=%s expiry=%v", txn.TransactionID, txn.ProductID, expiryDate)
            // Trial flag from the transaction itself, not from the client
            // (only ever upgrades false → true; a client-declared trial stays).
            if appleTxnIsFreeTrial(txn) && !req.IsTrial {
                req.IsTrial = true
                log.Printf("🆓 Apple JWS is a FREE_TRIAL start (offerType=%d): recording as trial, txn=%s", txn.OfferType, txn.TransactionID)
            }
        } else {
            // Legacy StoreKit 1 receipt (iOS < 15) — an opaque PKCS7 blob we
            // can't check offline. Grant only when Apple's own S2S pipeline
            // has already recorded this transaction; otherwise refuse
            // retryably. The app_account_token is stored below regardless of
            // outcome so the S2S notification can attribute the purchase and
            // grant entitlement server-side on its own.
            known, s2sExpiry := appleCorroboratedExpiry(req.TransactionID)
            if !known {
                if req.AppAccountToken != "" && email != "" {
                    if _, tErr := db.Exec(`UPDATE users SET app_account_token = ? WHERE email = ?`,
                        req.AppAccountToken, email); tErr != nil {
                        log.Printf("⚠️ Failed to store app_account_token pre-verification: %v", tErr)
                    }
                }
                log.Printf("❌ Apple legacy receipt without S2S corroboration (device %s, txn %q) — deferring to S2S", deviceID, req.TransactionID)
                w.WriteHeader(http.StatusServiceUnavailable)
                json.NewEncoder(w).Encode(map[string]interface{}{
                    "success": false,
                    "error":   "Purchase verification pending, will retry",
                })
                return
            }
            expiryDate = s2sExpiry
            log.Printf("✅ Apple legacy receipt corroborated by S2S: txn=%s expiry=%v", req.TransactionID, expiryDate)
        }
    }

    // Entitlement fields are the server's call, not the request's: length is
    // derived from the verified product id, and the type this endpoint can
    // grant is exactly 'paid'.
    grantedLength := productToLength(req.ProductID)

    // Use transaction to ensure atomicity
    tx, err := db.Begin()
    if err != nil {
        log.Printf("Error starting transaction: %v", err)
        w.WriteHeader(http.StatusInternalServerError)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Database error",
        })
        return
    }
    defer tx.Rollback()

    // Insert purchase record. OR IGNORE collapses re-confirmations of the
    // same Apple/Google receipt (same tx_id) into one row per purchase —
    // see unique index idx_purchase_unique on (email, transaction_id, store).
    // purchase_token + is_trial (D1/referral.go migration) let the Google
    // trial re-verifier poll the Play API until the trial converts to a real
    // charge — RTDN alone can't attribute that moment to a user.
    ensureReferralSchema()
    isTrialInt := 0
    if req.IsTrial {
        isTrialInt = 1
    }
    // The same receipt can already be in purchase_history under another
    // account: the S2S placeholder ("apple:<otxn>"), the anonymous device
    // account it was bought under, or a different real email (restore after
    // re-login / GDPR wipe). The unique index is per (email, txn, store), so
    // the insert below still counts as a new row — the first-purchase side
    // effects must look at the transaction, not the row (2026-09-25).
    prior := priorPurchaseRows(tx, req.Store, authoritativeTxnID)

    query := `INSERT OR IGNORE INTO purchase_history
              (email, device_id, product_id, transaction_id, purchase_date, expiry_date, subscription_type, subscription_length, store, purchase_token, is_trial)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

    insertRes, err := tx.Exec(query, email, deviceID, req.ProductID, authoritativeTxnID, purchaseDate, expiryDate, "paid", grantedLength, req.Store, req.PurchaseToken, isTrialInt)
    if err != nil {
        log.Printf("Error recording purchase: %v", err)
        w.WriteHeader(http.StatusInternalServerError)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Failed to record purchase",
        })
        return
    }

    // Also update user's subscription status in the users table. Type and
    // length are server-derived (see grantedLength above) — the request's
    // copies of these fields are ignored. The window only moves forward
    // (see subscriptionWindowUpdate): a re-delivered expired period must not
    // demote an active subscriber.
    var curLength string
    var curExpiry sql.NullString
    windowKnown := true
    if qErr := tx.QueryRow(`SELECT COALESCE(subscription_length, ''), subscription_expiry FROM users WHERE email = ?`, email).
        Scan(&curLength, &curExpiry); qErr != nil && qErr != sql.ErrNoRows {
        // Unknown current window: never write the incoming one blind (it may
        // be the replayed expired period) — refresh type/method only.
        log.Printf("⚠️ recordPurchase: current window lookup failed for %s: %v", email, qErr)
        windowKnown = false
    }
    newLength, newExpiry, advance := subscriptionWindowUpdate(curLength, curExpiry, grantedLength, expiryDate, time.Now())
    if !windowKnown {
        newLength, newExpiry, advance = curLength, nil, false
    }
    if advance {
        _, err = tx.Exec(`UPDATE users SET
                    subscription_type = 'paid',
                    subscription_length = ?,
                    subscription_expiry = ?,
                    last_payment_method = ?,
                    updated_at = CURRENT_TIMESTAMP
                    WHERE email = ?`, newLength, newExpiry, req.Store, email)
    } else if windowKnown && !subscriptionWindowActive(curLength, curExpiry, time.Now()) {
        // A replayed, already-expired period (iOS "restore" re-delivers old
        // receipts) on an account whose window has run out: keep the
        // expiry-sync downgrade — re-marking 'paid' here made the DB paid
        // count lie and flip-flopped with the expiry sync every launch.
        log.Printf("⏭ recordPurchase: expired period replayed (current=%q, incoming=%v) — subscription_type untouched, email=%s", curExpiry.String, expiryDate, email)
        _, err = tx.Exec(`UPDATE users SET
                    last_payment_method = ?,
                    updated_at = CURRENT_TIMESTAMP
                    WHERE email = ?`, req.Store, email)
    } else {
        log.Printf("⏭ recordPurchase: expiry kept (current=%q newer than incoming=%v) email=%s", curExpiry.String, expiryDate, email)
        _, err = tx.Exec(`UPDATE users SET
                    subscription_type = 'paid',
                    last_payment_method = ?,
                    updated_at = CURRENT_TIMESTAMP
                    WHERE email = ?`, req.Store, email)
    }
    if err != nil {
        log.Printf("Error updating user subscription: %v", err)
        // Continue anyway - purchase record is more important
    } else {
        log.Printf("✅ User subscription updated: email=%s, type=paid, length=%s, method=%s, window_advanced=%v", email, newLength, req.Store, advance)
    }

    // Commit transaction
    if err = tx.Commit(); err != nil {
        log.Printf("Error committing transaction: %v", err)
        w.WriteHeader(http.StatusInternalServerError)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Failed to save purchase",
        })
        return
    }

    log.Printf("✅ Purchase recorded: device=%s, product=%s, store=%s", deviceID, req.ProductID, req.Store)

    // Emit a server-authoritative purchase_completed funnel event, but ONLY when a
    // genuinely new purchase_history row was inserted (RowsAffected==1). The client's
    // in-app purchase_completed event is unreliable: StoreKit often replays new iOS
    // subscriptions through the stream as PurchaseStatus.restored, and purchases that
    // fail inline sync are persisted later via drainSyncQueue (which fires no event).
    // INSERT OR IGNORE collapses re-confirmations/restores of the same receipt to 0
    // rows affected, so this fires exactly once per real purchase and never on a
    // restore — keeping the funnel's "completed" count in lockstep with purchase_history.
    newRows, raErr := insertRes.RowsAffected()
    effects := recordPurchaseEffects(raErr == nil && newRows == 1, prior)
    if effects.funnelEvent {
        emitPurchaseCompletedEvent(deviceID, req.ProductID, req.Store, "server_record_purchase")
    }
    if effects.firstPurchase {
        // C2: welcome email on the user's first PAID purchase. Suppressed for
        // free trials (req.IsTrial) — a trial user is emailed later, when the
        // trial converts to a real charge (Apple S2S DID_RENEW). Guarded to
        // fire exactly once per account.
        if !req.IsTrial {
            maybeSendFirstPurchaseEmail(email)
            // D1: a real (non-trial) charge by an invited user triggers the
            // 1-month referral reward for both sides. Guarded exactly-once in
            // referral.go; trial starts are excluded here, trial conversions
            // arrive via applyAppleRenewal / the Google re-verifier instead.
            maybeGrantReferralPaidReward(email, deviceID)
        }
    }

    // Persist the StoreKit appAccountToken so future Apple S2S notifications
    // (e.g. renewals) attribute back to this account.
    if req.AppAccountToken != "" && email != "" {
        if _, tErr := db.Exec(`UPDATE users SET app_account_token = ? WHERE email = ?`,
            req.AppAccountToken, email); tErr != nil {
            log.Printf("⚠️ Failed to store app_account_token on purchase: %v", tErr)
        }
    }

    // Reconcile: if the Apple S2S handler had already recorded this transaction
    // as an unattributed placeholder (email "apple:<originalTransactionId>")
    // because the client hadn't synced yet, drop the placeholder now that we
    // have the real account. For an initial buy transaction_id == originalTransactionId.
    if req.Store == "apple" && authoritativeTxnID != "" {
        if _, dErr := db.Exec(
            `DELETE FROM purchase_history WHERE store='apple' AND email LIKE 'apple:%'
                AND (transaction_id = ? OR original_transaction_id = ?)`,
            authoritativeTxnID, authoritativeTxnID,
        ); dErr != nil {
            log.Printf("⚠️ placeholder reconcile failed: %v", dErr)
        }
    }

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success": true,
        "message": "Purchase recorded successfully",
    })
}

// Get purchase history for a user
func getPurchaseHistory(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Get claims from JWT middleware
    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    deviceID := claims.DeviceID

    query := `SELECT product_id, transaction_id, purchase_date, expiry_date, subscription_type, subscription_length, store, created_at
              FROM purchase_history WHERE device_id = ? ORDER BY purchase_date DESC`

    rows, err := db.Query(query, deviceID)
    if err != nil {
        log.Printf("Error fetching purchase history: %v", err)
        w.WriteHeader(http.StatusInternalServerError)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Failed to fetch purchase history",
        })
        return
    }
    defer rows.Close()

    var purchases []map[string]interface{}
    for rows.Next() {
        var productID, transactionID, subscriptionType, subscriptionLength, store string
        var purchaseDate, createdAt time.Time
        var expiryDate sql.NullTime

        if err := rows.Scan(&productID, &transactionID, &purchaseDate, &expiryDate, &subscriptionType, &subscriptionLength, &store, &createdAt); err != nil {
            log.Printf("Error scanning purchase row: %v", err)
            continue
        }

        purchase := map[string]interface{}{
            "product_id":          productID,
            "transaction_id":      transactionID,
            "purchase_date":       purchaseDate.Format(time.RFC3339),
            "subscription_type":   subscriptionType,
            "subscription_length": subscriptionLength,
            "store":               store,
            "created_at":          createdAt.Format(time.RFC3339),
        }
        if expiryDate.Valid {
            purchase["expiry_date"] = expiryDate.Time.Format(time.RFC3339)
        }
        purchases = append(purchases, purchase)
    }

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":   true,
        "purchases": purchases,
    })
}

// ============================================================================
// GDPR: DELETE USER DATA
// ============================================================================

// Delete all user data (GDPR Right to Erasure)
func deleteUserData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Get claims from JWT middleware
	claims, ok := r.Context().Value("claims").(*JWTClaims)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Unauthorized",
		})
		return
	}

	email := claims.Email
	deviceID := claims.DeviceID

	log.Printf("[GDPR] Data deletion requested for email=%s, device_id=%s", email, deviceID)

	// Delete from main database (keep purchase_history for tax/legal compliance)
	deletions := []struct {
		table string
		query string
		args  []interface{}
	}{
		{"auth_codes", "DELETE FROM auth_codes WHERE email = ?", []interface{}{email}},
		{"login_history", "DELETE FROM login_history WHERE email = ?", []interface{}{email}},
		{"users", "DELETE FROM users WHERE email = ?", []interface{}{email}},
	}

	deletedTables := []string{}
	for _, d := range deletions {
		result, err := db.Exec(d.query, d.args...)
		if err != nil {
			log.Printf("[GDPR] Error deleting from %s: %v", d.table, err)
			continue
		}
		rows, _ := result.RowsAffected()
		if rows > 0 {
			deletedTables = append(deletedTables, d.table)
		}
		log.Printf("[GDPR] Deleted %d rows from %s", rows, d.table)
	}

	// Delete from analytics database
	analyticsDeletions := []struct {
		table string
		query string
		args  []interface{}
	}{
		{"api_calls", "DELETE FROM api_calls WHERE device_id = ?", []interface{}{deviceID}},
		{"api_calls_monthly", "DELETE FROM api_calls_monthly WHERE device_id = ?", []interface{}{deviceID}},
		{"analytics_events", "DELETE FROM analytics_events WHERE device_id = ?", []interface{}{deviceID}},
	}

	for _, d := range analyticsDeletions {
		result, err := analyticsDB.Exec(d.query, d.args...)
		if err != nil {
			log.Printf("[GDPR] Error deleting from analytics.%s: %v", d.table, err)
			continue
		}
		rows, _ := result.RowsAffected()
		if rows > 0 {
			deletedTables = append(deletedTables, "analytics."+d.table)
		}
		log.Printf("[GDPR] Deleted %d rows from analytics.%s", rows, d.table)
	}

	log.Printf("[GDPR] Data deletion complete for %s. Affected tables: %v", email, deletedTables)

	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":        true,
		"message":        "All personal data has been deleted",
		"deleted_tables": deletedTables,
	})
}

// ============================================================================
// T2.B PARTNER INVITES
// ============================================================================
//
// Two endpoints back the invite-partner deep-link feature in the Flutter
// client. The flow is:
//
//   1. User A taps "Invite partner" → client POSTs /api/invites/create
//      with their birth data (the same fields the chart API takes).
//   2. Server stores it under a short random hash and returns the hash
//      plus a public share URL of the form
//      https://astrolytix.com/i/{hash} (universal/app-link entry point).
//   3. User A shares the URL via the system share sheet.
//   4. User B opens the URL → iOS Universal Link / Android App Link
//      routes them straight into the Astrolytix app, which calls
//      GET /api/invites/{hash} to retrieve User A's birth data and
//      compute the compatibility chart locally.
//   5. The first claim records claimed_by_email + claimed_at; subsequent
//      reads still succeed (one invite hash can be opened multiple times,
//      e.g. on a re-install) but only the first claimer counts for
//      attribution.
//
// Privacy: hashes are non-guessable (10 chars base32 = 50 bits). The
// payload is birth data — not credentials — and is only meaningful when
// combined with the recipient's own chart. Inviters can revoke (not yet
// implemented; left for a follow-up if abuse appears).

type CreateInviteRequest struct {
	InviterName string  `json:"inviter_name"`
	BirthDate   string  `json:"birth_date"`
	BirthTime   string  `json:"birth_time"`
	BirthLat    float64 `json:"birth_latitude"`
	BirthLon    float64 `json:"birth_longitude"`
	BirthPlace  string  `json:"birth_place"`
	BirthTZ     string  `json:"birth_timezone"`
}

type CreateInviteResponse struct {
	Success  bool   `json:"success"`
	Hash     string `json:"hash,omitempty"`
	ShareURL string `json:"share_url,omitempty"`
	Error    string `json:"error,omitempty"`
}

type GetInviteResponse struct {
	Success     bool    `json:"success"`
	Hash        string  `json:"hash,omitempty"`
	InviterName string  `json:"inviter_name,omitempty"`
	BirthDate   string  `json:"birth_date,omitempty"`
	BirthTime   string  `json:"birth_time,omitempty"`
	BirthLat    float64 `json:"birth_latitude,omitempty"`
	BirthLon    float64 `json:"birth_longitude,omitempty"`
	BirthPlace  string  `json:"birth_place,omitempty"`
	BirthTZ     string  `json:"birth_timezone,omitempty"`
	CreatedAt   string  `json:"created_at,omitempty"`
	Error       string  `json:"error,omitempty"`
}

// generateInviteHash returns a 10-character URL-safe base32 hash drawn
// from crypto/rand. 50 bits of entropy is well clear of brute-force
// attacks against /api/invites/{hash}.
func generateInviteHash() (string, error) {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // 31 chars, ambiguous chars dropped
	const length = 10
	hash := make([]byte, length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		hash[i] = alphabet[n.Int64()]
	}
	return string(hash), nil
}

// POST /api/invites/create — JWT required.
// Stores the inviter's birth data under a fresh hash and returns the
// hash + canonical share URL the client can drop into the system share
// sheet.
func createInvite(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	claims, ok := r.Context().Value("claims").(*JWTClaims)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(CreateInviteResponse{
			Success: false,
			Error:   "Unauthorized",
		})
		return
	}

	var req CreateInviteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(CreateInviteResponse{
			Success: false,
			Error:   "Invalid JSON: " + err.Error(),
		})
		return
	}

	if req.BirthDate == "" || req.BirthTime == "" || req.BirthPlace == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(CreateInviteResponse{
			Success: false,
			Error:   "birth_date, birth_time and birth_place are required",
		})
		return
	}

	// Generate a unique hash, retrying on the (extremely unlikely) collision.
	var hash string
	for attempt := 0; attempt < 5; attempt++ {
		h, err := generateInviteHash()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(CreateInviteResponse{
				Success: false,
				Error:   "Failed to generate hash: " + err.Error(),
			})
			return
		}
		var existing string
		row := db.QueryRow(`SELECT invite_hash FROM partner_invites WHERE invite_hash = ?`, h)
		if err := row.Scan(&existing); err == sql.ErrNoRows {
			hash = h
			break
		}
	}
	if hash == "" {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(CreateInviteResponse{
			Success: false,
			Error:   "Could not allocate invite hash",
		})
		return
	}

	_, err := db.Exec(`
        INSERT INTO partner_invites (
            invite_hash, inviter_email, inviter_name,
            birth_date, birth_time, birth_latitude, birth_longitude,
            birth_place, birth_timezone
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		hash, claims.Email, req.InviterName,
		req.BirthDate, req.BirthTime, req.BirthLat, req.BirthLon,
		req.BirthPlace, req.BirthTZ,
	)
	if err != nil {
		log.Printf("[invites] insert failed: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(CreateInviteResponse{
			Success: false,
			Error:   "Failed to store invite",
		})
		return
	}

	shareURL := fmt.Sprintf("https://astrolytix.com/i/%s", hash)
	log.Printf("[invites] created %s for %s", hash, claims.Email)

	json.NewEncoder(w).Encode(CreateInviteResponse{
		Success:  true,
		Hash:     hash,
		ShareURL: shareURL,
	})
}

// GET /api/invites/{hash} — public, no JWT required.
// Returns the inviter's birth data so the recipient app can compute a
// compatibility chart. Also marks the invite as claimed on first read
// (purely informational — the endpoint stays readable afterwards so the
// recipient can re-open the same link from another device).
func getInvite(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	vars := mux.Vars(r)
	hash := vars["hash"]
	if hash == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(GetInviteResponse{
			Success: false,
			Error:   "Missing invite hash",
		})
		return
	}

	var (
		inviterEmail string
		inviterName  string
		birthDate    string
		birthTime    string
		birthLat     float64
		birthLon     float64
		birthPlace   string
		birthTZ      string
		createdAt    string
		claimedBy    sql.NullString
	)
	row := db.QueryRow(`
        SELECT inviter_email, inviter_name, birth_date, birth_time,
               birth_latitude, birth_longitude, birth_place, birth_timezone,
               created_at, claimed_by_email
        FROM partner_invites WHERE invite_hash = ?`, hash)
	err := row.Scan(
		&inviterEmail, &inviterName, &birthDate, &birthTime,
		&birthLat, &birthLon, &birthPlace, &birthTZ,
		&createdAt, &claimedBy,
	)
	if err == sql.ErrNoRows {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(GetInviteResponse{
			Success: false,
			Error:   "Invite not found",
		})
		return
	}
	if err != nil {
		log.Printf("[invites] lookup failed for %s: %v", hash, err)
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(GetInviteResponse{
			Success: false,
			Error:   "Lookup failed",
		})
		return
	}

	// Best-effort first-claim record. We don't fail the read if it errors.
	if !claimedBy.Valid {
		_, _ = db.Exec(`
            UPDATE partner_invites
               SET claimed_at = CURRENT_TIMESTAMP
             WHERE invite_hash = ? AND claimed_at IS NULL`, hash)
	}

	json.NewEncoder(w).Encode(GetInviteResponse{
		Success:     true,
		Hash:        hash,
		InviterName: inviterName,
		BirthDate:   birthDate,
		BirthTime:   birthTime,
		BirthLat:    birthLat,
		BirthLon:    birthLon,
		BirthPlace:  birthPlace,
		BirthTZ:     birthTZ,
		CreatedAt:   createdAt,
	})
}

// ============================================================================
// EMAIL AUTHENTICATION
// ============================================================================

// Generate a 6-digit numeric code
func generateAuthCode() string {
    max := big.NewInt(1000000)
    n, err := rand.Int(rand.Reader, max)
    if err != nil {
        // Fallback to less secure random if crypto/rand fails
        return fmt.Sprintf("%06d", time.Now().UnixNano()%1000000)
    }
    return fmt.Sprintf("%06d", n.Int64())
}

// Validate email format
func isValidEmail(email string) bool {
    emailRegex := regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
    return emailRegex.MatchString(email)
}

// Send email using SMTP (Office 365 / GoDaddy M365)
// sendAuthCodeEmail mails the 6-digit code and, when [link] is non-empty,
// the one-tap sign-in link (auth_link.go). The code stays for the iOS
// keyboard suggestion / manual entry; the link is for the reader who left
// the app for the mail client (owner 2026-10-02).
func sendAuthCodeEmail(toEmail, code, link string) error {
    subject := "Your Astrolytix verification code"
    linkPart := ""
    if link != "" {
        linkPart = fmt.Sprintf(`

Or, on the phone with Astrolytix installed, sign in with one tap:
%s`, link)
    }
    body := fmt.Sprintf(`Hello,

Your verification code is: %s%s

The code and the link expire in 10 minutes.

If you didn't request this code, please ignore this email.

Best regards,
Astrolytix Team`, code, linkPart)
    return sendPlainEmail(toEmail, subject, body)
}

// sendPlainEmail sends a plain-text email via Microsoft Graph (preferred) or
// SMTP (fallback). Shared by transactional emails (auth codes, the
// first-purchase welcome, …) so they all use the same transport selection.
func sendPlainEmail(toEmail, subject, body string) error {
    // Parse the From address to get just the email part
    fromEmail := SMTP_USER
    fromName := "Astrolytix"
    if strings.Contains(SMTP_FROM, "<") && strings.Contains(SMTP_FROM, ">") {
        parts := strings.Split(SMTP_FROM, "<")
        fromName = strings.TrimSpace(parts[0])
        fromEmail = strings.TrimSuffix(parts[1], ">")
    }

    // Prefer Microsoft Graph (modern OAuth path); SMTP Basic Auth has been
    // progressively disabled by Microsoft tenant-by-tenant.
    if graphConfigured() {
        return sendEmailViaGraph(toEmail, fromName, subject, body)
    }

    if SMTP_USER == "" || SMTP_PASSWORD == "" {
        return fmt.Errorf("no email transport configured (set GRAPH_* or SMTP_* env vars)")
    }

    // Build MIME message
    msg := fmt.Sprintf("From: %s <%s>\r\n"+
        "To: %s\r\n"+
        "Subject: %s\r\n"+
        "MIME-Version: 1.0\r\n"+
        "Content-Type: text/plain; charset=\"UTF-8\"\r\n"+
        "\r\n"+
        "%s", fromName, fromEmail, toEmail, subject, body)

    // Connect to SMTP server with TLS
    addr := fmt.Sprintf("%s:%s", SMTP_HOST, SMTP_PORT)

    // Create TLS config
    tlsConfig := &tls.Config{
        ServerName: SMTP_HOST,
    }

    // Connect to server
    conn, err := tls.Dial("tcp", addr, tlsConfig)
    if err != nil {
        // Try STARTTLS instead (for port 587)
        log.Printf("Direct TLS failed, trying STARTTLS: %v", err)
        return sendAuthCodeEmailSTARTTLS(toEmail, fromEmail, fromName, subject, body)
    }
    defer conn.Close()

    // Create SMTP client
    client, err := smtp.NewClient(conn, SMTP_HOST)
    if err != nil {
        return fmt.Errorf("failed to create SMTP client: %v", err)
    }
    defer client.Close()

    // Authenticate
    auth := smtp.PlainAuth("", SMTP_USER, SMTP_PASSWORD, SMTP_HOST)
    if err = client.Auth(auth); err != nil {
        return fmt.Errorf("SMTP auth failed: %v", err)
    }

    // Set sender and recipient
    if err = client.Mail(fromEmail); err != nil {
        return fmt.Errorf("SMTP MAIL failed: %v", err)
    }
    if err = client.Rcpt(toEmail); err != nil {
        return fmt.Errorf("SMTP RCPT failed: %v", err)
    }

    // Send the email body
    w, err := client.Data()
    if err != nil {
        return fmt.Errorf("SMTP DATA failed: %v", err)
    }
    _, err = w.Write([]byte(msg))
    if err != nil {
        return fmt.Errorf("SMTP write failed: %v", err)
    }
    err = w.Close()
    if err != nil {
        return fmt.Errorf("SMTP close failed: %v", err)
    }

    return client.Quit()
}

// ---------------------------------------------------------------------------
// C2: first-paid-purchase welcome email
// ---------------------------------------------------------------------------

// userAppLanguage returns the most recently reported in-app language for an
// account (from the devices table), or "en" if unknown. Mirrors the "most
// recent device per user" query used by the language stats in languages.go.
func userAppLanguage(email string) string {
    var lang string
    db.QueryRow(`SELECT app_language FROM devices
        WHERE email = ? AND app_language IS NOT NULL AND app_language != ''
        ORDER BY language_updated_at DESC LIMIT 1`,
        strings.ToLower(strings.TrimSpace(email))).Scan(&lang)
    lang = strings.ToLower(strings.TrimSpace(lang))
    if lang == "" {
        return "en"
    }
    return lang
}

// firstPurchaseEmail returns the localized subject + body for the first-paid
// welcome email, falling back to English for any unsupported language. Copy is
// short plain-text (matches the Graph/SMTP transport). Translations mirror the
// app's supported language set; refine wording as needed.
func firstPurchaseEmail(lang string) (string, string) {
    type tmpl struct{ subject, body string }
    m := map[string]tmpl{
        "en": {"Welcome to Astrolytix Premium 🌟", "Thank you for subscribing to Astrolytix Premium!\n\nYour full personalized astrology is now unlocked — detailed forecasts, power periods, the life timeline and unlimited readings.\n\nClear skies,\nThe Astrolytix Team"},
        "ru": {"Добро пожаловать в Astrolytix Premium 🌟", "Спасибо за оформление подписки Astrolytix Premium!\n\nТеперь вам открыта полная персональная астрология — подробные прогнозы, периоды силы, линия жизни и безлимитные разборы.\n\nЯсного неба,\nКоманда Astrolytix"},
        "es": {"Bienvenido a Astrolytix Premium 🌟", "¡Gracias por suscribirte a Astrolytix Premium!\n\nYa tienes desbloqueada toda tu astrología personalizada: pronósticos detallados, periodos de poder, la línea de vida y lecturas ilimitadas.\n\nCielos despejados,\nEl equipo de Astrolytix"},
        "fr": {"Bienvenue sur Astrolytix Premium 🌟", "Merci de vous être abonné à Astrolytix Premium !\n\nToute votre astrologie personnalisée est maintenant débloquée : prévisions détaillées, périodes de puissance, la ligne de vie et des lectures illimitées.\n\nCiel dégagé,\nL'équipe Astrolytix"},
        "de": {"Willkommen bei Astrolytix Premium 🌟", "Danke, dass du Astrolytix Premium abonniert hast!\n\nDeine komplette personalisierte Astrologie ist jetzt freigeschaltet – detaillierte Prognosen, Kraftperioden, die Lebenslinie und unbegrenzte Auswertungen.\n\nKlaren Himmel,\nDein Astrolytix-Team"},
        "it": {"Benvenuto in Astrolytix Premium 🌟", "Grazie per esserti abbonato ad Astrolytix Premium!\n\nLa tua astrologia personalizzata completa è ora sbloccata: previsioni dettagliate, periodi di potere, la linea della vita e letture illimitate.\n\nCieli sereni,\nIl team di Astrolytix"},
        "pt": {"Bem-vindo ao Astrolytix Premium 🌟", "Obrigado por assinar o Astrolytix Premium!\n\nToda a sua astrologia personalizada está agora desbloqueada: previsões detalhadas, períodos de poder, a linha da vida e leituras ilimitadas.\n\nCéus limpos,\nEquipe Astrolytix"},
        "zh": {"欢迎使用 Astrolytix Premium 🌟", "感谢您订阅 Astrolytix Premium！\n\n您的完整个性化占星现已解锁——详细预测、能量时段、人生时间线以及无限次解读。\n\n晴空万里，\nAstrolytix 团队"},
        "ja": {"Astrolytix Premium へようこそ 🌟", "Astrolytix Premium にご登録いただきありがとうございます！\n\n詳細な予報、パワーピリオド、ライフタイムライン、無制限のリーディングなど、あなた専用の占いがすべて解放されました。\n\n晴れやかな空を、\nAstrolytix チーム"},
        "ko": {"Astrolytix Premium에 오신 것을 환영합니다 🌟", "Astrolytix Premium을 구독해 주셔서 감사합니다!\n\n상세 예보, 파워 피리어드, 인생 타임라인, 무제한 리딩 등 모든 맞춤 점성술이 이제 열렸습니다.\n\n맑은 하늘을 바라며,\nAstrolytix 팀"},
        "hi": {"Astrolytix Premium में आपका स्वागत है 🌟", "Astrolytix Premium की सदस्यता लेने के लिए धन्यवाद!\n\nअब आपकी पूरी व्यक्तिगत ज्योतिष अनलॉक हो गई है — विस्तृत भविष्यवाणियाँ, शक्ति काल, जीवन रेखा और असीमित रीडिंग।\n\nशुभकामनाएँ,\nAstrolytix टीम"},
        "ar": {"مرحبًا بك في Astrolytix Premium 🌟", "شكرًا لاشتراكك في Astrolytix Premium!\n\nأصبح كامل علم التنجيم المخصص لك متاحًا الآن — توقعات مفصلة، وفترات القوة، والخط الزمني للحياة، وقراءات غير محدودة.\n\nمع أطيب التمنيات،\nفريق Astrolytix"},
        "tr": {"Astrolytix Premium'a hoş geldiniz 🌟", "Astrolytix Premium aboneliğiniz için teşekkürler!\n\nKişiselleştirilmiş astrolojinizin tamamı artık açık — ayrıntılı tahminler, güç dönemleri, yaşam zaman çizelgesi ve sınırsız yorumlar.\n\nAçık gökler dileğiyle,\nAstrolytix Ekibi"},
        "uk": {"Ласкаво просимо до Astrolytix Premium 🌟", "Дякуємо за оформлення підписки Astrolytix Premium!\n\nТепер вам відкрито всю персональну астрологію — докладні прогнози, періоди сили, лінію життя та безлімітні розбори.\n\nЯсного неба,\nКоманда Astrolytix"},
        "pl": {"Witamy w Astrolytix Premium 🌟", "Dziękujemy za subskrypcję Astrolytix Premium!\n\nTwoja pełna spersonalizowana astrologia jest już odblokowana — szczegółowe prognozy, okresy mocy, oś czasu życia i nieograniczone odczyty.\n\nPogodnego nieba,\nZespół Astrolytix"},
        "nl": {"Welkom bij Astrolytix Premium 🌟", "Bedankt voor je abonnement op Astrolytix Premium!\n\nJe volledige persoonlijke astrologie is nu ontgrendeld — gedetailleerde voorspellingen, krachtperioden, de levenslijn en onbeperkte readings.\n\nHeldere hemel,\nHet Astrolytix-team"},
        "mr": {"Astrolytix Premium मध्ये आपले स्वागत आहे 🌟", "Astrolytix Premium ची सदस्यता घेतल्याबद्दल धन्यवाद!\n\nआता आपले संपूर्ण वैयक्तिक ज्योतिष अनलॉक झाले आहे — सविस्तर भविष्यवाण्या, शक्ती कालावधी, जीवनरेषा आणि अमर्याद रीडिंग.\n\nशुभेच्छा,\nAstrolytix टीम"},
        "te": {"Astrolytix Premiumకు స్వాగతం 🌟", "Astrolytix Premium సభ్యత్వం తీసుకున్నందుకు ధన్యవాదాలు!\n\nఇప్పుడు మీ పూర్తి వ్యక్తిగత జ్యోతిష్యం అన్‌లాక్ అయింది — వివరమైన అంచనాలు, శక్తి కాలాలు, జీవిత కాలరేఖ మరియు అపరిమిత రీడింగ్‌లు.\n\nశుభాకాంక్షలతో,\nAstrolytix బృందం"},
        "ta": {"Astrolytix Premium-க்கு வரவேற்கிறோம் 🌟", "Astrolytix Premium சந்தா எடுத்ததற்கு நன்றி!\n\nஇப்போது உங்கள் முழு தனிப்பயன் ஜோதிடம் திறக்கப்பட்டது — விரிவான கணிப்புகள், சக்தி காலங்கள், வாழ்க்கைக் காலவரிசை மற்றும் வரம்பற்ற ரீடிங்குகள்.\n\nநல்வாழ்த்துகளுடன்,\nAstrolytix குழு"},
        "kn": {"Astrolytix Premiumಗೆ ಸ್ವಾಗತ 🌟", "Astrolytix Premium ಚಂದಾದಾರಿಕೆ ಪಡೆದದ್ದಕ್ಕೆ ಧನ್ಯವಾದಗಳು!\n\nಈಗ ನಿಮ್ಮ ಸಂಪೂರ್ಣ ವೈಯಕ್ತಿಕ ಜ್ಯೋತಿಷ್ಯ ಅನ್‌ಲಾಕ್ ಆಗಿದೆ — ವಿವರವಾದ ಮುನ್ಸೂಚನೆಗಳು, ಶಕ್ತಿ ಅವಧಿಗಳು, ಜೀವನ ಕಾಲರೇಖೆ ಮತ್ತು ಅಪರಿಮಿತ ರೀಡಿಂಗ್‌ಗಳು.\n\nಶುಭ ಹಾರೈಕೆಗಳೊಂದಿಗೆ,\nAstrolytix ತಂಡ"},
    }
    t, ok := m[lang]
    if !ok {
        t = m["en"]
    }
    return t.subject, t.body
}

// maybeSendFirstPurchaseEmail sends the welcome email the FIRST time a real
// PAID charge is confirmed for an account, exactly once. The guard UPDATE flips
// first_purchase_emailed_at from NULL for only the first caller, so it's
// race-safe across the two paths that call it (the client purchase sync and the
// Apple S2S renewal that follows a free trial). On send failure the flag is
// cleared so a later paid event can retry. Fire-and-forget from callers.
func maybeSendFirstPurchaseEmail(email string) {
    email = strings.ToLower(strings.TrimSpace(email))
    // Only real, deliverable addresses — skip Apple S2S placeholders
    // ("apple:<otxn>") and any non-email account id.
    if email == "" || strings.HasPrefix(email, "apple:") ||
        !strings.Contains(email, "@") || !strings.Contains(email, ".") {
        return
    }
    res, err := db.Exec(`UPDATE users SET first_purchase_emailed_at = CURRENT_TIMESTAMP
        WHERE email = ? AND first_purchase_emailed_at IS NULL`, email)
    if err != nil {
        log.Printf("⚠️ first-purchase email guard failed for %s: %v", email, err)
        return
    }
    if n, _ := res.RowsAffected(); n != 1 {
        return // already emailed, or no matching user row
    }
    lang := userAppLanguage(email)
    subject, body := firstPurchaseEmail(lang)
    if err := sendPlainEmail(email, subject, body); err != nil {
        log.Printf("⚠️ first-purchase email send failed for %s: %v — clearing guard to retry", email, err)
        db.Exec(`UPDATE users SET first_purchase_emailed_at = NULL WHERE email = ?`, email)
        return
    }
    log.Printf("✉️ first-purchase welcome email sent to %s (lang=%s)", email, lang)
}

// adminSendEmail sends a one-off plain-text email to a user from the standard
// Astrolytix transactional address. Same admin gate as send-push: allowlisted
// admin email + admin secret + one-time 2FA code from /api/admin/request-code.
func adminSendEmail(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    var req struct {
        AdminEmail       string `json:"admin_email"`
        AdminSecret      string `json:"admin_secret"`
        VerificationCode string `json:"verification_code"`
        To               string `json:"to"`
        Subject          string `json:"subject"`
        Body             string `json:"body"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid request"})
        return
    }

    if !isAdminEmail(req.AdminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }
    if ADMIN_SECRET_KEY != "" && req.AdminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid admin secret"})
        return
    }
    if req.VerificationCode == "" {
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Verification code required"})
        return
    }
    var codeID int
    var expiresAt time.Time
    if err := db.QueryRow(`SELECT id, expires_at FROM auth_codes WHERE email = ? AND code = ? AND used = 0`,
        req.AdminEmail, req.VerificationCode).Scan(&codeID, &expiresAt); err != nil {
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid or expired verification code"})
        return
    }
    if time.Now().After(expiresAt) {
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Verification code has expired"})
        return
    }
    db.Exec(`UPDATE auth_codes SET used = 1 WHERE id = ?`, codeID)

    to := strings.ToLower(strings.TrimSpace(req.To))
    if to == "" || !strings.Contains(to, "@") || !strings.Contains(to, ".") {
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "valid 'to' address required"})
        return
    }
    if strings.TrimSpace(req.Subject) == "" || strings.TrimSpace(req.Body) == "" {
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "subject and body required"})
        return
    }

    if err := sendPlainEmail(to, req.Subject, req.Body); err != nil {
        log.Printf("❌ [adminSendEmail] send to %s failed: %v", to, err)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": err.Error()})
        return
    }
    log.Printf("✉️ [adminSendEmail] sent to %s (subject: %s) by %s", to, req.Subject, req.AdminEmail)
    json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "sent_to": to})
}

// loginAuth implements LOGIN authentication for SMTP (required by Office 365)
type loginAuth struct {
    username, password string
}

func LoginAuth(username, password string) smtp.Auth {
    return &loginAuth{username, password}
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
    return "LOGIN", []byte{}, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
    if more {
        switch string(fromServer) {
        case "Username:":
            return []byte(a.username), nil
        case "Password:":
            return []byte(a.password), nil
        default:
            return nil, fmt.Errorf("unknown server response: %s", fromServer)
        }
    }
    return nil, nil
}

// Send email using STARTTLS (for port 587)
func sendAuthCodeEmailSTARTTLS(toEmail, fromEmail, fromName, subject, body string) error {
    addr := fmt.Sprintf("%s:%s", SMTP_HOST, SMTP_PORT)

    // Build MIME message
    msg := fmt.Sprintf("From: %s <%s>\r\n"+
        "To: %s\r\n"+
        "Subject: %s\r\n"+
        "MIME-Version: 1.0\r\n"+
        "Content-Type: text/plain; charset=\"UTF-8\"\r\n"+
        "\r\n"+
        "%s", fromName, fromEmail, toEmail, subject, body)

    // Connect to server
    conn, err := smtp.Dial(addr)
    if err != nil {
        return fmt.Errorf("failed to connect to SMTP server: %v", err)
    }
    defer conn.Close()

    // Send EHLO
    if err = conn.Hello("localhost"); err != nil {
        return fmt.Errorf("SMTP EHLO failed: %v", err)
    }

    // Start TLS
    tlsConfig := &tls.Config{
        ServerName: SMTP_HOST,
    }
    if err = conn.StartTLS(tlsConfig); err != nil {
        return fmt.Errorf("SMTP STARTTLS failed: %v", err)
    }

    // Authenticate using LOGIN auth (required by Office 365)
    auth := LoginAuth(SMTP_USER, SMTP_PASSWORD)
    if err = conn.Auth(auth); err != nil {
        return fmt.Errorf("SMTP auth failed: %v", err)
    }

    // Set sender and recipient
    if err = conn.Mail(fromEmail); err != nil {
        return fmt.Errorf("SMTP MAIL failed: %v", err)
    }
    if err = conn.Rcpt(toEmail); err != nil {
        return fmt.Errorf("SMTP RCPT failed: %v", err)
    }

    // Send the email body
    w, err := conn.Data()
    if err != nil {
        return fmt.Errorf("SMTP DATA failed: %v", err)
    }
    _, err = w.Write([]byte(msg))
    if err != nil {
        return fmt.Errorf("SMTP write failed: %v", err)
    }
    err = w.Close()
    if err != nil {
        return fmt.Errorf("SMTP close failed: %v", err)
    }

    return conn.Quit()
}

// ----------------------------------------------------------------------------
// Microsoft Graph API mail sender
//
// Uses the OAuth2 client_credentials flow (app-only auth) to obtain a token,
// then POSTs to /v1.0/users/{sender}/sendMail. Replaces the legacy SMTP path
// that Microsoft has been disabling tenant-by-tenant.
//
// Setup: Azure AD app registration with Microsoft Graph "Mail.Send" application
// permission and admin consent. Three env vars: GRAPH_TENANT_ID,
// GRAPH_CLIENT_ID, GRAPH_CLIENT_SECRET. Sender mailbox: GRAPH_SENDER.
// ----------------------------------------------------------------------------

type graphTokenCacheT struct {
    token     string
    expiresAt time.Time
    mu        sync.Mutex
}

var graphTokenCache graphTokenCacheT

func graphConfigured() bool {
    return GRAPH_TENANT_ID != "" && GRAPH_CLIENT_ID != "" && GRAPH_CLIENT_SECRET != ""
}

func getGraphAccessToken() (string, error) {
    graphTokenCache.mu.Lock()
    defer graphTokenCache.mu.Unlock()

    if graphTokenCache.token != "" && time.Now().Before(graphTokenCache.expiresAt.Add(-60*time.Second)) {
        return graphTokenCache.token, nil
    }

    if !graphConfigured() {
        return "", fmt.Errorf("Graph credentials not configured")
    }

    tokenURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", GRAPH_TENANT_ID)
    form := url.Values{}
    form.Set("client_id", GRAPH_CLIENT_ID)
    form.Set("client_secret", GRAPH_CLIENT_SECRET)
    form.Set("scope", "https://graph.microsoft.com/.default")
    form.Set("grant_type", "client_credentials")

    client := &http.Client{Timeout: 15 * time.Second}
    resp, err := client.PostForm(tokenURL, form)
    if err != nil {
        return "", fmt.Errorf("token request failed: %v", err)
    }
    defer resp.Body.Close()
    body, _ := io.ReadAll(resp.Body)
    if resp.StatusCode != http.StatusOK {
        return "", fmt.Errorf("token endpoint returned %d: %s", resp.StatusCode, string(body))
    }
    var tr struct {
        AccessToken string `json:"access_token"`
        ExpiresIn   int    `json:"expires_in"`
    }
    if err := json.Unmarshal(body, &tr); err != nil {
        return "", fmt.Errorf("decode token: %v", err)
    }
    if tr.AccessToken == "" {
        return "", fmt.Errorf("empty access_token in response: %s", string(body))
    }
    graphTokenCache.token = tr.AccessToken
    graphTokenCache.expiresAt = time.Now().Add(time.Duration(tr.ExpiresIn) * time.Second)
    return tr.AccessToken, nil
}

// sendEmailViaGraph sends a plain-text email via Microsoft Graph as GRAPH_SENDER.
// fromName is included as the display name in the From header.
func sendEmailViaGraph(toEmail, fromName, subject, body string) error {
    token, err := getGraphAccessToken()
    if err != nil {
        return err
    }

    payload := map[string]interface{}{
        "message": map[string]interface{}{
            "subject": subject,
            "body": map[string]interface{}{
                "contentType": "Text",
                "content":     body,
            },
            "toRecipients": []map[string]interface{}{
                {"emailAddress": map[string]string{"address": toEmail}},
            },
            "from": map[string]interface{}{
                "emailAddress": map[string]string{
                    "address": GRAPH_SENDER,
                    "name":    fromName,
                },
            },
        },
        "saveToSentItems": false,
    }
    payloadJSON, err := json.Marshal(payload)
    if err != nil {
        return fmt.Errorf("marshal payload: %v", err)
    }

    sendURL := fmt.Sprintf("https://graph.microsoft.com/v1.0/users/%s/sendMail", url.PathEscape(GRAPH_SENDER))
    req, err := http.NewRequest("POST", sendURL, bytes.NewReader(payloadJSON))
    if err != nil {
        return err
    }
    req.Header.Set("Authorization", "Bearer "+token)
    req.Header.Set("Content-Type", "application/json")

    client := &http.Client{Timeout: 30 * time.Second}
    resp, err := client.Do(req)
    if err != nil {
        return fmt.Errorf("graph sendMail request failed: %v", err)
    }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusAccepted { // Graph sendMail returns 202
        respBody, _ := io.ReadAll(resp.Body)
        return fmt.Errorf("graph sendMail returned %d: %s", resp.StatusCode, string(respBody))
    }
    return nil
}

// Rate limiter for email requests (prevent abuse)
var emailRateLimiter = NewDeviceLimiter()

// Request auth code - sends 6-digit code to email
func requestAuthCode(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")
    log.Println("📧 [requestAuthCode] Received request")

    // Parse request
    var req EmailAuthRequestCode
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Invalid request format",
        })
        return
    }

    // Validate email
    email := strings.ToLower(strings.TrimSpace(req.Email))
    if email == "" || !isValidEmail(email) {
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Invalid email address",
        })
        return
    }

    // Rate limit by email (1 request per minute)
    limiter := emailRateLimiter.GetLimiter(email)
    if !limiter.Allow() {
        w.WriteHeader(http.StatusTooManyRequests)
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Please wait before requesting another code",
        })
        return
    }

    // Apple Review test account — fixed code, no email sent
    if email == "astrolytix.tester2@gmail.com" {
        code := "000000"
        expiresAt := time.Now().Add(AUTH_CODE_EXP)
        db.Exec(`UPDATE auth_codes SET used = 1 WHERE email = ? AND used = 0`, email)
        db.Exec(`INSERT INTO auth_codes (email, code, device_id, expires_at) VALUES (?, ?, ?, ?)`,
            email, code, req.DeviceID, expiresAt)
        log.Printf("✅ Apple Review test account — code %s stored for %s", code, email)
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: true,
            Message: "Verification code sent to your email",
        })
        return
    }

    // Generate 6-digit code + the one-tap sign-in link token (auth_link.go):
    // both live in the same auth_codes row, so either consumes the other.
    code := generateAuthCode()
    expiresAt := time.Now().Add(AUTH_CODE_EXP)
    linkToken, lerr := newAuthLinkToken()
    if lerr != nil {
        log.Printf("⚠️ Sign-in link token generation failed, code-only mail: %v", lerr)
        linkToken = ""
    }

    // Invalidate any existing unused codes for this email
    _, err := db.Exec(`UPDATE auth_codes SET used = 1 WHERE email = ? AND used = 0`, email)
    if err != nil {
        log.Printf("❌ Failed to invalidate old codes: %v", err)
    }

    // Store the code in database
    _, err = db.Exec(`INSERT INTO auth_codes (email, code, device_id, expires_at, link_token) VALUES (?, ?, ?, ?, ?)`,
        email, code, req.DeviceID, expiresAt, sql.NullString{String: linkToken, Valid: linkToken != ""})
    if err != nil {
        log.Printf("❌ Failed to store auth code: %v", err)
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Failed to generate code",
        })
        return
    }

    // Send email
    log.Printf("📧 Sending auth code to %s", email)
    if err := sendAuthCodeEmail(email, code, authLinkURL(linkToken)); err != nil {
        log.Printf("❌ Failed to send email: %v", err)
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Failed to send email. Please try again.",
        })
        return
    }

    log.Printf("✅ Auth code sent to %s (expires: %v)", email, expiresAt)
    json.NewEncoder(w).Encode(EmailAuthResponse{
        Success: true,
        Message: "Verification code sent to your email",
    })
}

// Verify auth code - validates code and returns JWT tokens
func verifyAuthCode(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")
    log.Println("🔐 [verifyAuthCode] Received request")

    // Parse request
    var req EmailAuthVerifyCode
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Invalid request format",
        })
        return
    }

    // Validate input
    email := strings.ToLower(strings.TrimSpace(req.Email))
    code := strings.TrimSpace(req.Code)
    deviceID := strings.TrimSpace(req.DeviceID)

    if email == "" || !isValidEmail(email) {
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Invalid email address",
        })
        return
    }

    if code == "" || len(code) != 6 {
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Invalid verification code",
        })
        return
    }

    if deviceID == "" {
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Device ID is required",
        })
        return
    }

    // Look up the code in database
    var storedCode string
    var expiresAt time.Time
    var used int

    err := db.QueryRow(`SELECT code, expires_at, used FROM auth_codes
                        WHERE email = ? AND used = 0
                        ORDER BY created_at DESC LIMIT 1`, email).Scan(&storedCode, &expiresAt, &used)

    if err == sql.ErrNoRows {
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "No verification code found. Please request a new one.",
        })
        return
    } else if err != nil {
        log.Printf("❌ Database error: %v", err)
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Verification failed",
        })
        return
    }

    // Check if code is expired
    if time.Now().After(expiresAt) {
        // Mark as used
        db.Exec(`UPDATE auth_codes SET used = 1 WHERE email = ? AND code = ?`, email, storedCode)
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Verification code has expired. Please request a new one.",
        })
        return
    }

    // Verify the code
    if code != storedCode {
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Invalid verification code",
        })
        return
    }

    completeEmailLogin(w, email, storedCode, deviceID,
        strings.TrimSpace(req.DeviceName), strings.TrimSpace(req.Platform))
}

// completeEmailLogin is the shared second half of the e-mail login, reached
// once the caller has matched the 6-digit code (verifyAuthCode) or the
// sign-in link token (verifyAuthLink, auth_link.go) against an unused,
// unexpired auth_codes row: device limit BEFORE consuming the code, mark the
// row used, create/refresh the user, entitlement (device OR referral),
// login history, identity, device session, JWT pair.
func completeEmailLogin(w http.ResponseWriter, email, storedCode, deviceID, deviceName, platform string) {
    // Enforce the concurrent-device limit BEFORE consuming the code, so a
    // rejected login doesn't burn the user's verification code. A device that
    // is already active (re-login on a known device) is always allowed; only a
    // brand-new device that would exceed the limit is rejected.
    if !isDeviceActive(email, deviceID) {
        if active := countActiveDevices(email); active >= MAX_ACTIVE_DEVICES {
            log.Printf("🚫 Device limit reached for %s (%d active) — rejecting new device %s", email, active, deviceID)
            emitDeviceLimitEvent(deviceID, platform, active)
            json.NewEncoder(w).Encode(EmailAuthResponse{
                Success: false,
                Error:   "Device limit reached",
                Code:    "device_limit",
            })
            return
        }
    }

    // Mark code as used
    _, err := db.Exec(`UPDATE auth_codes SET used = 1 WHERE email = ? AND code = ?`, email, storedCode)
    if err != nil {
        log.Printf("❌ Failed to mark code as used: %v", err)
    }

    // NEW V2 SCHEMA: Check if user exists by email in users
    var subscriptionType, subscriptionLength string
    var subscriptionExpiry sql.NullString

    err = db.QueryRow(`SELECT subscription_type, subscription_length, subscription_expiry FROM users WHERE email = ?`, email).
        Scan(&subscriptionType, &subscriptionLength, &subscriptionExpiry)

    if err == sql.ErrNoRows {
        // New user - create account with email
        subscriptionType = "free"
        subscriptionLength = "monthly"

        _, err = db.Exec(`INSERT INTO users (email, subscription_type, subscription_length, current_device_id)
                          VALUES (?, ?, ?, ?)`,
            email, subscriptionType, subscriptionLength, deviceID)
        if err != nil {
            log.Printf("❌ Failed to create user: %v", err)
            json.NewEncoder(w).Encode(EmailAuthResponse{
                Success: false,
                Error:   "Failed to create account",
            })
            return
        }
        log.Printf("✅ New user created: %s (device: %s)", email, deviceID)
    } else if err != nil {
        log.Printf("❌ Database error: %v", err)
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Verification failed",
        })
        return
    } else {
        // Existing user - update current_device_id (for tracking)
        _, err = db.Exec(`UPDATE users SET current_device_id = ?, updated_at = CURRENT_TIMESTAMP WHERE email = ?`,
            deviceID, email)
        if err != nil {
            log.Printf("⚠️ Failed to update device: %v", err)
        }

        // Check if subscription is expired
        if subscriptionExpiry.Valid && subscriptionExpiry.String != "" {
            expiryTime, perr := parseDBTime(subscriptionExpiry.String)
            if perr != nil {
                log.Printf("⚠️ Could not parse subscription_expiry for %s: %v (raw=%q)", email, perr, subscriptionExpiry.String)
            } else if time.Now().After(expiryTime) {
                log.Printf("⚠️ Subscription expired for %s on %s — downgrading to free", email, expiryTime.Format(time.RFC3339))
                subscriptionType = "free"
            }
        }
        if subscriptionType == "paid" && expiryMissingForPlan(subscriptionExpiry, subscriptionLength) {
            log.Printf("⚠️ Paid %s plan without expiry for %s — treated as free (A203 д)", subscriptionLength, email)
            subscriptionType = "free"
        }

        log.Printf("✅ Existing user logged in: %s (device: %s, plan: %s)", email, deviceID, subscriptionType)
    }

    // OR-with-device entitlement (email stays optional): an IAP subscription is
    // attributed to whichever identity (email or anonymous device account) was
    // active at purchase time. If the email account isn't paid, honor an active
    // subscription on the SAME device so the JWT reflects it without forcing the
    // purchase onto the email account. getUserInfo applies the same OR.
    if subscriptionType != "paid" && deviceID != "" {
        var dType, dLength string
        var dExpiry sql.NullString
        if e := db.QueryRow(`SELECT subscription_type, subscription_length, subscription_expiry FROM users WHERE email = ?`,
            deviceID+"@device.astrolytix.app").Scan(&dType, &dLength, &dExpiry); e == nil && dType == "paid" {
            devActive := !expiryMissingForPlan(dExpiry, dLength) // A203 д
            if dExpiry.Valid && dExpiry.String != "" {
                if t, perr := parseDBTime(dExpiry.String); perr == nil && time.Now().After(t) {
                    devActive = false
                }
            }
            if devActive {
                subscriptionType, subscriptionLength = "paid", dLength
                log.Printf("🔗 [completeEmailLogin] %s entitled via device account %s", email, deviceID)
            }
        }
    }

    // D1: referral-reward premium (only when no store subscription is active —
    // see referral.go for the queued-days model).
    if subscriptionType != "paid" {
        if _, ok := referralEntitlement(email, deviceID); ok {
            subscriptionType = "paid"
            log.Printf("🎁 [completeEmailLogin] %s entitled via referral reward", email)
        }
    }

    // Record login in history
    db.Exec(`INSERT INTO login_history (email, device_id) VALUES (?, ?)`, email, deviceID)

    // Keep the trial/quota identity group intact when the hardware half of the
    // device_id has drifted since registration (identity.go).
    adoptIdentityOnLogin(deviceID)

    // Register / re-activate this device session (powers My Devices + the limit)
    registerDevice(email, deviceID, deviceName, platform)

    // Generate JWT tokens with EMAIL as primary identity
    accessToken, err := generateAccessToken(email, deviceID, subscriptionType, subscriptionLength)
    if err != nil {
        log.Printf("❌ Failed to generate access token: %v", err)
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Failed to generate token",
        })
        return
    }

    refreshToken, err := generateRefreshToken(email, deviceID, subscriptionType, subscriptionLength)
    if err != nil {
        log.Printf("❌ Failed to generate refresh token: %v", err)
        json.NewEncoder(w).Encode(EmailAuthResponse{
            Success: false,
            Error:   "Failed to generate token",
        })
        return
    }

    log.Printf("✅ Auth successful for %s, tokens generated", email)

    json.NewEncoder(w).Encode(EmailAuthResponse{
        Success:      true,
        Message:      "Email verified successfully",
        AccessToken:  accessToken,
        RefreshToken: refreshToken,
        ExpiresIn:    int64(ACCESS_TOKEN_EXP.Seconds()),
        Email:        email,
    })
}

// listDevices returns the caller's active (non-revoked) device sessions for
// the "My Devices" screen. The requesting device is lazily registered so it
// always appears, even for sessions created before this feature shipped.
func listDevices(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok || claims.Email == "" {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }

    // Ensure the current device is represented (with a name if provided).
    registerDevice(claims.Email, claims.DeviceID,
        strings.TrimSpace(r.URL.Query().Get("device_name")),
        strings.TrimSpace(r.URL.Query().Get("platform")))

    rows, err := db.Query(`SELECT device_id, COALESCE(device_name, ''), COALESCE(platform, ''), last_seen, created_at
                           FROM devices WHERE email = ? AND revoked = 0
                           ORDER BY last_seen DESC`, claims.Email)
    if err != nil {
        log.Printf("❌ listDevices query: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Database error"})
        return
    }
    defer rows.Close()

    devices := []map[string]interface{}{}
    for rows.Next() {
        var did, name, platform, lastSeen, createdAt string
        if err := rows.Scan(&did, &name, &platform, &lastSeen, &createdAt); err != nil {
            continue
        }
        devices = append(devices, map[string]interface{}{
            "device_id":   did,
            "device_name": name,
            "platform":    platform,
            "last_seen":   lastSeen,
            "created_at":  createdAt,
            "is_current":  did == claims.DeviceID,
        })
    }

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":     true,
        "devices":     devices,
        "max_devices": MAX_ACTIVE_DEVICES,
    })
}

// logoutDevices revokes one or more device sessions for the caller's email.
// Revoked devices are rejected by the auth middleware on their next request.
func logoutDevices(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok || claims.Email == "" {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }

    var req struct {
        DeviceIDs []string `json:"device_ids"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.DeviceIDs) == 0 {
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "No devices specified"})
        return
    }

    revoked := 0
    for _, did := range req.DeviceIDs {
        did = strings.TrimSpace(did)
        if did == "" {
            continue
        }
        res, err := db.Exec(`UPDATE devices SET revoked = 1 WHERE email = ? AND device_id = ?`, claims.Email, did)
        if err != nil {
            log.Printf("⚠️ logoutDevices revoke failed for %s/%s: %v", claims.Email, did, err)
            continue
        }
        if n, _ := res.RowsAffected(); n > 0 {
            revoked++
        }
    }

    log.Printf("🔒 %s logged out %d device(s)", claims.Email, revoked)
    json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "revoked": revoked})
}

// ============================================================================
// ADMIN ENDPOINTS
// ============================================================================

// Check if email is in admin list
func isAdminEmail(email string) bool {
    email = strings.ToLower(strings.TrimSpace(email))
    for _, adminEmail := range ADMIN_EMAILS {
        if strings.ToLower(adminEmail) == email {
            return true
        }
    }
    return false
}

// Admin endpoint to request verification code (Step 1)
// This sends a 6-digit code to the admin's email
func adminRequestCode(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")
    log.Println("🔐 [adminRequestCode] Received request")

    var req AdminRequestCodeRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid request format",
        })
        return
    }

    // Validate admin email is in allowed list
    if !isAdminEmail(req.AdminEmail) {
        log.Printf("❌ [adminRequestCode] Unauthorized email: %s", req.AdminEmail)
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    // Validate admin secret (REQUIRED for admin operations)
    if ADMIN_SECRET_KEY == "" {
        log.Println("❌ [adminRequestCode] ADMIN_SECRET_KEY not configured on server")
        w.WriteHeader(http.StatusInternalServerError)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Admin secret not configured on server",
        })
        return
    }

    if req.AdminSecret != ADMIN_SECRET_KEY {
        log.Printf("❌ [adminRequestCode] Invalid admin secret")
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid admin secret",
        })
        return
    }

    // Generate 6-digit code using crypto/rand
    code := generateAuthCode()
    expiresAt := time.Now().Add(10 * time.Minute)

    // Store code in database (reuse auth_codes table)
    _, err := db.Exec(`INSERT INTO auth_codes (email, code, device_id, expires_at) VALUES (?, ?, ?, ?)`,
        strings.ToLower(req.AdminEmail), code, "admin-action", expiresAt)
    if err != nil {
        log.Printf("❌ [adminRequestCode] Failed to store code: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Failed to generate code",
        })
        return
    }

    // Send email with code
    subject := "🔐 Admin Verification Code - Astrolytix"
    body := fmt.Sprintf(`
Your admin verification code is:

%s

This code expires in 10 minutes.

If you did not request this code, please ignore this email and check your server security.

⚠️ Never share this code with anyone.
`, code)

    // Get from email info
    fromEmail := SMTP_USER
    fromName := "Astrolytix"
    if strings.Contains(SMTP_FROM, "<") && strings.Contains(SMTP_FROM, ">") {
        parts := strings.Split(SMTP_FROM, "<")
        fromName = strings.TrimSpace(parts[0])
        fromEmail = strings.TrimSuffix(parts[1], ">")
    }

    var sendErr error
    if graphConfigured() {
        sendErr = sendEmailViaGraph(req.AdminEmail, fromName, subject, body)
    } else {
        sendErr = sendAuthCodeEmailSTARTTLS(req.AdminEmail, fromEmail, fromName, subject, body)
    }
    if sendErr != nil {
        log.Printf("❌ [adminRequestCode] Failed to send email: %v", sendErr)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Failed to send verification email",
        })
        return
    }

    log.Printf("✅ [adminRequestCode] Verification code sent to %s", req.AdminEmail)
    json.NewEncoder(w).Encode(map[string]interface{}{
        "success": true,
        "message": "Verification code sent to your email",
    })
}

// Admin endpoint to grant subscription to any user by email (Step 2)
// Requires: admin email + admin secret + verification code
func adminGrantSubscription(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")
    log.Println("🔐 [adminGrantSubscription] Received request")

    // Parse request
    var req AdminGrantSubscriptionRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid request format",
        })
        return
    }

    // Step 1: Validate admin email is in allowed list
    if !isAdminEmail(req.AdminEmail) {
        log.Printf("❌ [adminGrantSubscription] Unauthorized admin email: %s", req.AdminEmail)
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized: Not an admin email",
        })
        return
    }

    // Step 2: Validate admin secret (REQUIRED)
    if ADMIN_SECRET_KEY == "" {
        log.Println("❌ [adminGrantSubscription] ADMIN_SECRET_KEY not configured")
        w.WriteHeader(http.StatusInternalServerError)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Admin secret not configured on server",
        })
        return
    }

    if req.AdminSecret != ADMIN_SECRET_KEY {
        log.Printf("❌ [adminGrantSubscription] Invalid admin secret")
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized: Invalid admin secret",
        })
        return
    }

    // Step 3: Validate verification code
    if req.VerificationCode == "" {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Verification code required. Call /api/admin/request-code first.",
        })
        return
    }

    // Check code in database
    var codeID int
    var expiresAt time.Time
    err := db.QueryRow(`SELECT id, expires_at FROM auth_codes
                        WHERE email = ? AND code = ? AND used = 0 AND device_id = 'admin-action'
                        ORDER BY created_at DESC LIMIT 1`,
        strings.ToLower(req.AdminEmail), req.VerificationCode).Scan(&codeID, &expiresAt)

    if err == sql.ErrNoRows {
        log.Printf("❌ [adminGrantSubscription] Invalid verification code")
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid or expired verification code",
        })
        return
    } else if err != nil {
        log.Printf("❌ [adminGrantSubscription] Database error: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Database error",
        })
        return
    }

    // Check if code expired
    if time.Now().After(expiresAt) {
        log.Printf("❌ [adminGrantSubscription] Verification code expired")
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Verification code expired. Request a new one.",
        })
        return
    }

    // Mark code as used
    db.Exec(`UPDATE auth_codes SET used = 1 WHERE id = ?`, codeID)

    // Validate target email
    targetEmail := strings.ToLower(strings.TrimSpace(req.Email))
    if targetEmail == "" || !isValidEmail(targetEmail) {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid target email address",
        })
        return
    }

    // Validate subscription type
    if req.SubscriptionType != "free" && req.SubscriptionType != "paid" {
        req.SubscriptionType = "paid" // Default to paid for grants
    }

    // Validate subscription length
    if req.SubscriptionLength != "monthly" && req.SubscriptionLength != "yearly" && req.SubscriptionLength != "lifetime" {
        req.SubscriptionLength = "yearly" // Default to yearly
    }

    // Calculate expiry date
    var subscriptionExpiry *time.Time
    if req.DurationDays > 0 {
        expiry := time.Now().AddDate(0, 0, req.DurationDays)
        subscriptionExpiry = &expiry
    } else if req.SubscriptionLength == "lifetime" {
        // Lifetime = 100 years from now (effectively permanent)
        expiry := time.Now().AddDate(100, 0, 0)
        subscriptionExpiry = &expiry
    } else if req.SubscriptionLength == "yearly" {
        expiry := time.Now().AddDate(1, 0, 0)
        subscriptionExpiry = &expiry
    } else {
        // Monthly
        expiry := time.Now().AddDate(0, 1, 0)
        subscriptionExpiry = &expiry
    }

    // V2 SCHEMA: Check if user exists by email in users
    var existingID int
    err = db.QueryRow(`SELECT id FROM users WHERE email = ?`, targetEmail).Scan(&existingID)

    // Stamp last_payment_method='admin' on the user row so the renewal-channel
    // logic (computeRenewalChannel) treats this user correctly without
    // depending on the startup backfill at setupDatabase. Paid grants only —
    // 'free' downgrades clear the marker since there is no payment to attribute.
    grantPaymentMethod := "admin"
    if req.SubscriptionType != "paid" {
        grantPaymentMethod = ""
    }

    if err == sql.ErrNoRows {
        // User doesn't exist - create record (they will get tokens when they sign in)
        log.Printf("🔵 [adminGrantSubscription] Creating new user record for %s", targetEmail)

        _, err = db.Exec(`INSERT INTO users (email, subscription_type, subscription_length, subscription_expiry, last_payment_method)
                          VALUES (?, ?, ?, ?, ?)`,
            targetEmail,
            req.SubscriptionType,
            req.SubscriptionLength,
            subscriptionExpiry,
            grantPaymentMethod)

        if err != nil {
            log.Printf("❌ [adminGrantSubscription] Failed to create user: %v", err)
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": false,
                "error":   "Failed to create user record",
            })
            return
        }
    } else if err != nil {
        log.Printf("❌ [adminGrantSubscription] Database error: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Database error",
        })
        return
    } else {
        // User exists - update their subscription
        log.Printf("🔵 [adminGrantSubscription] Updating existing user %s", targetEmail)

        _, err = db.Exec(`UPDATE users SET
                          subscription_type = ?,
                          subscription_length = ?,
                          subscription_expiry = ?,
                          last_payment_method = ?,
                          updated_at = CURRENT_TIMESTAMP
                          WHERE email = ?`,
            req.SubscriptionType,
            req.SubscriptionLength,
            subscriptionExpiry,
            grantPaymentMethod,
            targetEmail)

        if err != nil {
            log.Printf("❌ [adminGrantSubscription] Failed to update user: %v", err)
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": false,
                "error":   "Failed to update subscription",
            })
            return
        }
    }

    // Audit row in purchase_history so admin grants are first-class events,
    // not implied by an empty payment column. transaction_id includes a
    // nanosecond timestamp so re-grants for the same user produce distinct
    // rows (the unique index is on email+tx_id+store).
    if req.SubscriptionType == "paid" {
        adminTxID := fmt.Sprintf("admin-%d", time.Now().UnixNano())
        adminProductID := fmt.Sprintf("admin_grant_%s", req.SubscriptionLength)
        var deviceID sql.NullString
        _ = db.QueryRow(`SELECT current_device_id FROM users WHERE email = ?`, targetEmail).Scan(&deviceID)
        if _, phErr := db.Exec(`INSERT OR IGNORE INTO purchase_history
            (email, device_id, product_id, transaction_id, purchase_date, expiry_date, subscription_type, subscription_length, store)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            targetEmail, deviceID.String, adminProductID, adminTxID, time.Now(), subscriptionExpiry,
            req.SubscriptionType, req.SubscriptionLength, "admin"); phErr != nil {
            log.Printf("⚠️ [adminGrantSubscription] purchase_history insert failed: %v", phErr)
        }
    }

    expiryStr := "never"
    if subscriptionExpiry != nil {
        expiryStr = subscriptionExpiry.Format("2006-01-02")
    }

    log.Printf("✅ [adminGrantSubscription] Granted %s %s subscription to %s (expires: %s)",
        req.SubscriptionLength, req.SubscriptionType, targetEmail, expiryStr)

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":              true,
        "message":              fmt.Sprintf("Subscription granted to %s", targetEmail),
        "email":                targetEmail,
        "subscription_type":    req.SubscriptionType,
        "subscription_length":  req.SubscriptionLength,
        "subscription_expiry":  expiryStr,
    })
}

// Admin endpoint to cancel (downgrade to free) a user's subscription
// Requires: admin email + admin secret + verification code
func adminCancelSubscription(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	log.Println("🔐 [adminCancelSubscription] Received request")

	var req struct {
		AdminEmail       string `json:"admin_email"`
		AdminSecret      string `json:"admin_secret"`
		VerificationCode string `json:"verification_code"`
		Email            string `json:"email"` // target user
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid request format"})
		return
	}

	// Validate admin email
	if !isAdminEmail(req.AdminEmail) {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized: Not an admin email"})
		return
	}

	// Validate admin secret
	if ADMIN_SECRET_KEY == "" || req.AdminSecret != ADMIN_SECRET_KEY {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized: Invalid admin secret"})
		return
	}

	// Validate verification code
	if req.VerificationCode == "" {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Verification code required"})
		return
	}

	var codeID int
	var expiresAt time.Time
	err := db.QueryRow(`SELECT id, expires_at FROM auth_codes
		WHERE email = ? AND code = ? AND used = 0 AND device_id = 'admin-action'
		ORDER BY created_at DESC LIMIT 1`,
		strings.ToLower(req.AdminEmail), req.VerificationCode).Scan(&codeID, &expiresAt)

	if err == sql.ErrNoRows {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid or expired verification code"})
		return
	} else if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Database error"})
		return
	}
	if time.Now().After(expiresAt) {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Verification code expired. Request a new one."})
		return
	}
	db.Exec(`UPDATE auth_codes SET used = 1 WHERE id = ?`, codeID)

	// Validate target email
	targetEmail := strings.ToLower(strings.TrimSpace(req.Email))
	if targetEmail == "" || !isValidEmail(targetEmail) {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid target email address"})
		return
	}

	// Check user exists
	var existingID int
	err = db.QueryRow(`SELECT id FROM users WHERE email = ?`, targetEmail).Scan(&existingID)
	if err == sql.ErrNoRows {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "User not found"})
		return
	} else if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Database error"})
		return
	}

	// Downgrade to free: clear subscription type, length, expiry, payment method
	_, err = db.Exec(`UPDATE users SET
		subscription_type = 'free',
		subscription_length = 'monthly',
		subscription_expiry = NULL,
		last_payment_method = NULL,
		updated_at = CURRENT_TIMESTAMP
		WHERE email = ?`, targetEmail)
	if err != nil {
		log.Printf("❌ [adminCancelSubscription] Failed to cancel: %v", err)
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Failed to cancel subscription"})
		return
	}

	log.Printf("✅ [adminCancelSubscription] Cancelled subscription for %s by admin %s", targetEmail, req.AdminEmail)

	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("Subscription cancelled for %s", targetEmail),
		"email":   targetEmail,
	})
}

// Bot endpoint: check if email exists in users table (no 2FA, uses BOT_API_SECRET)
func botCheckEmail(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    botSecret := r.URL.Query().Get("bot_secret")
    email := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("email")))

    if BOT_API_SECRET == "" || botSecret != BOT_API_SECRET {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }

    if email == "" || !isValidEmail(email) {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid email"})
        return
    }

    var id int
    err := db.QueryRow(`SELECT id FROM users WHERE email = ?`, email).Scan(&id)
    if err == sql.ErrNoRows {
        w.WriteHeader(http.StatusNotFound)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Email not found"})
        return
    } else if err != nil {
        w.WriteHeader(http.StatusInternalServerError)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Database error"})
        return
    }

    log.Printf("✅ [botCheckEmail] Email found: %s", email)
    json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "email": email})
}

// Bot endpoint: grant subscription (no 2FA, authenticated via BOT_API_SECRET)
func botGrantSubscription(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")
    log.Println("🤖 [botGrantSubscription] Received request")

    var req BotGrantSubscriptionRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid request format"})
        return
    }

    if BOT_API_SECRET == "" || req.BotSecret != BOT_API_SECRET {
        log.Println("❌ [botGrantSubscription] Invalid bot secret")
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }

    targetEmail := strings.ToLower(strings.TrimSpace(req.Email))
    if targetEmail == "" || !isValidEmail(targetEmail) {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid email"})
        return
    }

    if req.SubscriptionType != "free" && req.SubscriptionType != "paid" {
        req.SubscriptionType = "paid"
    }
    if req.SubscriptionLength != "monthly" && req.SubscriptionLength != "yearly" && req.SubscriptionLength != "lifetime" {
        req.SubscriptionLength = "monthly"
    }

    var subscriptionExpiry *time.Time
    if req.DurationDays > 0 {
        expiry := time.Now().AddDate(0, 0, req.DurationDays)
        subscriptionExpiry = &expiry
    } else if req.SubscriptionLength == "lifetime" {
        expiry := time.Now().AddDate(100, 0, 0)
        subscriptionExpiry = &expiry
    } else if req.SubscriptionLength == "yearly" {
        expiry := time.Now().AddDate(1, 0, 0)
        subscriptionExpiry = &expiry
    } else {
        expiry := time.Now().AddDate(0, 1, 0)
        subscriptionExpiry = &expiry
    }

    var existingID int
    err := db.QueryRow(`SELECT id FROM users WHERE email = ?`, targetEmail).Scan(&existingID)
    if err == sql.ErrNoRows {
        log.Printf("🔵 [botGrantSubscription] Creating new user record for %s", targetEmail)
        _, err = db.Exec(`INSERT INTO users (email, subscription_type, subscription_length, subscription_expiry, last_payment_method) VALUES (?, ?, ?, ?, ?)`,
            targetEmail, req.SubscriptionType, req.SubscriptionLength, subscriptionExpiry, req.PaymentMethod)
        if err != nil {
            log.Printf("❌ [botGrantSubscription] Failed to create user: %v", err)
            w.WriteHeader(http.StatusInternalServerError)
            json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Failed to create user record"})
            return
        }
    } else if err != nil {
        log.Printf("❌ [botGrantSubscription] Database error: %v", err)
        w.WriteHeader(http.StatusInternalServerError)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Database error"})
        return
    } else {
        log.Printf("🔵 [botGrantSubscription] Updating existing user %s", targetEmail)
        _, err = db.Exec(`UPDATE users SET subscription_type = ?, subscription_length = ?, subscription_expiry = ?, last_payment_method = ?, updated_at = CURRENT_TIMESTAMP WHERE email = ?`,
            req.SubscriptionType, req.SubscriptionLength, subscriptionExpiry, req.PaymentMethod, targetEmail)
        if err != nil {
            log.Printf("❌ [botGrantSubscription] Failed to update user: %v", err)
            w.WriteHeader(http.StatusInternalServerError)
            json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Failed to update subscription"})
            return
        }
    }

    expiryStr := "never"
    if subscriptionExpiry != nil {
        expiryStr = subscriptionExpiry.Format("2006-01-02")
    }

    if req.SubscriptionType == "paid" && req.PaymentMethod != "" {
        var deviceID sql.NullString
        _ = db.QueryRow(`SELECT current_device_id FROM users WHERE email = ?`, targetEmail).Scan(&deviceID)
        productID := fmt.Sprintf("bot_%s_%s", req.PaymentMethod, req.SubscriptionLength)
        _, phErr := db.Exec(`INSERT OR IGNORE INTO purchase_history
            (email, device_id, product_id, transaction_id, purchase_date, expiry_date, subscription_type, subscription_length, store)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            targetEmail, deviceID.String, productID, req.TransactionID, time.Now(), subscriptionExpiry,
            req.SubscriptionType, req.SubscriptionLength, req.PaymentMethod)
        if phErr != nil {
            log.Printf("⚠️ [botGrantSubscription] purchase_history insert failed: %v", phErr)
        }
    }

    log.Printf("✅ [botGrantSubscription] Granted %s %s to %s via %s (expires: %s, txn: %s)",
        req.SubscriptionLength, req.SubscriptionType, targetEmail, req.PaymentMethod, expiryStr, req.TransactionID)

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":             true,
        "message":             fmt.Sprintf("Subscription granted to %s", targetEmail),
        "email":               targetEmail,
        "subscription_type":   req.SubscriptionType,
        "subscription_length": req.SubscriptionLength,
        "subscription_expiry": expiryStr,
    })
}

// Admin endpoint to list all users with subscriptions
// adminDeviceSharing surfaces accounts using a subscription on many devices —
// a signal for sharing/resale. Returns emails with >= `min` active devices
// (default 3), with platform spread, historical distinct-device count, and
// subscription status, sorted by active device count descending.
func adminDeviceSharing(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    adminEmail := r.URL.Query().Get("admin_email")
    adminSecret := r.URL.Query().Get("admin_secret")
    if !isAdminEmail(adminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }
    if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid admin secret"})
        return
    }

    minDevices := 3
    if v := r.URL.Query().Get("min"); v != "" {
        if n, err := strconv.Atoi(v); err == nil && n > 0 {
            minDevices = n
        }
    }

    rows, err := db.Query(`
        SELECT d.email,
               COUNT(*) AS active_devices,
               COALESCE(GROUP_CONCAT(DISTINCT d.platform), '') AS platforms,
               MAX(d.last_seen) AS last_seen,
               (SELECT COUNT(DISTINCT lh.device_id) FROM login_history lh WHERE lh.email = d.email) AS historical_devices,
               COALESCE(u.subscription_type, 'free') AS subscription_type,
               u.subscription_expiry
        FROM devices d
        LEFT JOIN users u ON u.email = d.email
        WHERE d.revoked = 0 AND d.email NOT LIKE '%@device.astrolytix.app'
        GROUP BY d.email
        HAVING active_devices >= ?
        ORDER BY active_devices DESC, historical_devices DESC
        LIMIT 500`, minDevices)
    if err != nil {
        log.Printf("❌ adminDeviceSharing query: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Database error"})
        return
    }
    defer rows.Close()

    accounts := []map[string]interface{}{}
    for rows.Next() {
        var email, platforms, subType string
        var lastSeen, subExpiry sql.NullString
        var activeDevices, historicalDevices int
        if err := rows.Scan(&email, &activeDevices, &platforms, &lastSeen, &historicalDevices, &subType, &subExpiry); err != nil {
            continue
        }
        accounts = append(accounts, map[string]interface{}{
            "email":               email,
            "active_devices":      activeDevices,
            "historical_devices":  historicalDevices,
            "platforms":           platforms,
            "last_seen":           lastSeen.String,
            "subscription_type":   subType,
            "subscription_expiry": subExpiry.String,
        })
    }

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":      true,
        "min_devices":  minDevices,
        "max_devices":  MAX_ACTIVE_DEVICES,
        "count":        len(accounts),
        "accounts":     accounts,
    })
}

func adminListUsers(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Get admin email and secret from query params or headers
    adminEmail := r.URL.Query().Get("admin_email")
    adminSecret := r.URL.Query().Get("admin_secret")

    if !isAdminEmail(adminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid admin secret",
        })
        return
    }

    // Device platform + model enrichment for the Users table / per-user card.
    // Two sources, by coverage:
    //   * analytics_events (analyticsDB) keyed by the compound device_id — this
    //     matches users.current_device_id and covers the most devices.
    //   * devices table (users db) keyed by email — fewer rows, but it carries
    //     the human-readable model (device_name, e.g. "iPhone15,3").
    // normPlatform folds the two casings ("ios"/"iOS") into one display value.
    normPlatform := func(p string) string {
        switch strings.ToLower(strings.TrimSpace(p)) {
        case "ios":
            return "iOS"
        case "android":
            return "Android"
        default:
            return ""
        }
    }

    // device_id -> platform, from analytics events (best platform coverage).
    platByDevice := map[string]string{}
    if analyticsDB != nil {
        if pRows, pErr := analyticsDB.Query(
            `SELECT device_id, platform FROM analytics_events WHERE platform != '' GROUP BY device_id`); pErr == nil {
            for pRows.Next() {
                var did, plat string
                if pRows.Scan(&did, &plat) == nil {
                    if np := normPlatform(plat); np != "" {
                        platByDevice[did] = np
                    }
                }
            }
            pRows.Close()
        }
    }

    // email -> {platform, model}, from the devices table (carries the model).
    // Ordered oldest-first so the most recently seen device wins; only
    // non-empty values overwrite, so a stale blank never clobbers a real one.
    type devInfo struct{ platform, model string }
    devByEmail := map[string]devInfo{}
    if dRows, dErr := db.Query(
        `SELECT email, COALESCE(platform,''), COALESCE(device_name,'') FROM devices ORDER BY last_seen ASC`); dErr == nil {
        for dRows.Next() {
            var em, plat, model string
            if dRows.Scan(&em, &plat, &model) == nil {
                info := devByEmail[em]
                if np := normPlatform(plat); np != "" {
                    info.platform = np
                }
                if strings.TrimSpace(model) != "" {
                    info.model = model
                }
                devByEmail[em] = info
            }
        }
        dRows.Close()
    }

    // V2 SCHEMA: Query all users from users
    rows, err := db.Query(`SELECT id, email, subscription_type, subscription_length,
                           subscription_expiry, COALESCE(is_super, 0), current_device_id, created_at, updated_at
                           FROM users ORDER BY updated_at DESC`)
    if err != nil {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Database error",
        })
        return
    }
    defer rows.Close()

    var users []map[string]interface{}
    for rows.Next() {
        var id int
        var email, subType, subLength string
        var subExpiry, currentDeviceID, createdAt, updatedAt sql.NullString
        var isSuper int

        err := rows.Scan(&id, &email, &subType, &subLength, &subExpiry, &isSuper, &currentDeviceID, &createdAt, &updatedAt)
        if err != nil {
            continue
        }

        // Resolve platform (analytics by device_id first, then devices by
        // email) and model (devices by email only).
        di := devByEmail[email]
        platform := platByDevice[currentDeviceID.String]
        if platform == "" {
            platform = di.platform
        }

        user := map[string]interface{}{
            "id":                  id,
            "email":               email,
            "subscription_type":   subType,
            "subscription_length": subLength,
            "subscription_expiry": subExpiry.String,
            "is_super":            isSuper == 1,
            "current_device_id":   currentDeviceID.String,
            "platform":            platform,
            "device_model":        di.model,
            "created_at":          createdAt.String,
            "updated_at":          updatedAt.String,
        }
        users = append(users, user)
    }

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success": true,
        "users":   users,
        "count":   len(users),
    })
}

// Admin endpoint to toggle super status for a user (requires 2FA verification code)
func adminToggleSuper(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    var req struct {
        AdminEmail       string `json:"admin_email"`
        AdminSecret      string `json:"admin_secret"`
        VerificationCode string `json:"verification_code"`
        DeviceID         string `json:"device_id"`
        Email            string `json:"email"`
        IsSuper          bool   `json:"is_super"`
    }

    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid request",
        })
        return
    }

    // Validate admin credentials
    if !isAdminEmail(req.AdminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    if ADMIN_SECRET_KEY != "" && req.AdminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid admin secret",
        })
        return
    }

    // Verify the email code (2FA required for super toggle)
    if req.VerificationCode == "" {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Verification code required",
        })
        return
    }

    var codeID int
    var expiresAt time.Time
    err := db.QueryRow(`SELECT id, expires_at FROM auth_codes WHERE email = ? AND code = ? AND used = 0`,
        req.AdminEmail, req.VerificationCode).Scan(&codeID, &expiresAt)
    if err != nil {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid or expired verification code",
        })
        return
    }

    if time.Now().After(expiresAt) {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Verification code has expired",
        })
        return
    }

    // Mark code as used
    db.Exec(`UPDATE auth_codes SET used = 1 WHERE id = ?`, codeID)

    // V2 SCHEMA: Find user by email (email is now required)
    targetEmail := strings.ToLower(strings.TrimSpace(req.Email))
    if targetEmail == "" {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Email is required",
        })
        return
    }

    // Update is_super flag
    superValue := 0
    if req.IsSuper {
        superValue = 1
    }

    result, err := db.Exec(`UPDATE users SET is_super = ?, updated_at = CURRENT_TIMESTAMP WHERE email = ?`,
        superValue, targetEmail)
    if err != nil {
        log.Printf("Error updating super status: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Database error",
        })
        return
    }

    rowsAffected, _ := result.RowsAffected()
    if rowsAffected == 0 {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "User not found",
        })
        return
    }

    log.Printf("✅ Admin %s toggled super status for %s to %v", req.AdminEmail, targetEmail, req.IsSuper)

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":  true,
        "email":    targetEmail,
        "is_super": req.IsSuper,
        "message":  "Super status updated successfully",
    })
}

// BarnumReportRequest is one answer-specificity telemetry row sent by the app
// after an interpretive AI answer.
type BarnumReportRequest struct {
    Feature     string  `json:"feature"`
    Model       string  `json:"model"`
    Language    string  `json:"language"`
    Sentences   int     `json:"sentences"`
    Anchored    int     `json:"anchored"`
    Specificity float64 `json:"specificity"`
    Judged         bool `json:"judged"`
    BarnumFound    int  `json:"barnum_found"`
    BarnumAfter    int  `json:"barnum_after"`
    BarnumSymbolic int  `json:"barnum_symbolic"`
    Corrected      bool `json:"corrected"`
}

// barnumReport ingests one Barnum / answer-specificity telemetry row.
// JWT-protected; the device identity comes from the token, never the body.
func barnumReport(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }

    var req BarnumReportRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid request body"})
        return
    }
    if req.Feature == "" {
        req.Feature = "other"
    }

    logBarnumReport(claims.DeviceID, req.Feature, req.Model, req.Language,
        req.Sentences, req.Anchored, req.Specificity, req.Judged,
        req.BarnumFound, req.BarnumAfter, req.BarnumSymbolic, req.Corrected)

    json.NewEncoder(w).Encode(map[string]interface{}{"success": true})
}

// GuardEventRequest is one AI-guard telemetry row sent by the app when a
// defensive layer of the AI pipeline fires (or fails). Counts only — never
// answer text.
type GuardEventRequest struct {
    Feature  string `json:"feature"`
    Kind     string `json:"kind"`
    Model    string `json:"model"`
    Language string `json:"language"`
    Count    int    `json:"count"`
    Detail   string `json:"detail"`
    // Optional since 2026-08-28; older clients simply omit them.
    AppVersion     string `json:"app_version"`
    RulesetVersion string `json:"ruleset_version"`
    // Optional since 2026-10-26: per-answer chain id (see ChatGPTProxyRequest).
    AnswerID string `json:"answer_id"`
}

// aiGuardReport ingests one AI-guard telemetry row. JWT-protected; the
// device identity comes from the token, never the body.
func aiGuardReport(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    claims, ok := r.Context().Value("claims").(*JWTClaims)
    if !ok {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }

    var req GuardEventRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid request body"})
        return
    }
    if req.Kind == "" {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "kind is required"})
        return
    }
    if req.Feature == "" {
        req.Feature = "other"
    }

    logGuardEvent(claims.DeviceID, req.Feature, req.Kind, req.Model,
        req.Language, req.Count, req.Detail, req.AppVersion, req.RulesetVersion, req.AnswerID)

    json.NewEncoder(w).Encode(map[string]interface{}{"success": true})
}

// adminGetGuardStats returns AI-guard event statistics aggregated by kind and
// feature for the Stellar Vault dashboard. Read-only, admin-gated. Optional
// ?days=N limits the window (default 30; days=0 → all time).
func adminGetGuardStats(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    adminEmail := r.URL.Query().Get("admin_email")
    adminSecret := r.URL.Query().Get("admin_secret")

    if !isAdminEmail(adminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }
    if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid admin secret"})
        return
    }
    if analyticsDB == nil {
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Analytics database not initialized"})
        return
    }

    days := 30
    if d := r.URL.Query().Get("days"); d != "" {
        if n, err := strconv.Atoi(d); err == nil && n >= 0 {
            days = n
        }
    }

    const selectSQL = `
        SELECT kind, feature,
               COUNT(*)               AS events,
               COALESCE(SUM(count),0) AS total_count,
               COUNT(DISTINCT device_id) AS devices,
               MAX(created_at)        AS last_seen
        FROM ai_guard_events`

    var rows *sql.Rows
    var err error
    if days > 0 {
        rows, err = analyticsDB.Query(selectSQL+`
        WHERE created_at >= datetime('now', ?)
        GROUP BY kind, feature ORDER BY kind, events DESC`, fmt.Sprintf("-%d days", days))
    } else {
        rows, err = analyticsDB.Query(selectSQL + `
        GROUP BY kind, feature ORDER BY kind, events DESC`)
    }
    if err != nil {
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": err.Error()})
        return
    }
    defer rows.Close()

    byKind := []map[string]interface{}{}
    for rows.Next() {
        var kind, feature, lastSeen string
        var events, totalCount, devices int
        if err := rows.Scan(&kind, &feature, &events, &totalCount, &devices, &lastSeen); err != nil {
            continue
        }
        byKind = append(byKind, map[string]interface{}{
            "kind":        kind,
            "feature":     feature,
            "events":      events,
            "total_count": totalCount,
            "devices":     devices,
            "last_seen":   lastSeen,
        })
    }

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success": true,
        "days":    days,
        "rows":    byKind,
    })
}

// adminGetGuardForms returns the DISTINCT flagged-FORM snippets captured in
// ai_guard_events.detail — the word-form fix-worklist built from real
// content (owner decision 17.08.2026, feedback-loop). Read-only, admin-
// gated. The detail is astrology-interpretation prose with no PII (birth
// data lives in the chart input, not the answer). Optional ?days=N (default
// 7; 0 = all time), ?kind=K (default extcheck_item_doubtful; '*' = any),
// ?limit=N (default 500).
func adminGetGuardForms(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	adminEmail := r.URL.Query().Get("admin_email")
	adminSecret := r.URL.Query().Get("admin_secret")

	if !isAdminEmail(adminEmail) {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
		return
	}
	if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid admin secret"})
		return
	}
	if analyticsDB == nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Analytics database not initialized"})
		return
	}

	days := 7
	if d := r.URL.Query().Get("days"); d != "" {
		if n, err := strconv.Atoi(d); err == nil && n >= 0 {
			days = n
		}
	}
	kind := "extcheck_item_doubtful"
	if k := r.URL.Query().Get("kind"); k != "" {
		kind = k
	}
	limit := 500
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 5000 {
			limit = n
		}
	}

	sqlStr := `
		SELECT detail, language,
		       COUNT(*)                  AS events,
		       COALESCE(SUM(count),0)    AS total_count,
		       COUNT(DISTINCT device_id) AS devices,
		       MIN(created_at)           AS first_seen,
		       MAX(created_at)           AS last_seen
		FROM ai_guard_events
		WHERE detail != ''`
	args := []interface{}{}
	if days > 0 {
		sqlStr += ` AND created_at >= datetime('now', ?)`
		args = append(args, fmt.Sprintf("-%d days", days))
	}
	if kind != "*" {
		sqlStr += ` AND kind = ?`
		args = append(args, kind)
	}
	sqlStr += ` GROUP BY detail, language ORDER BY events DESC LIMIT ?`
	args = append(args, limit)

	rows, err := analyticsDB.Query(sqlStr, args...)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": err.Error()})
		return
	}
	defer rows.Close()

	forms := []map[string]interface{}{}
	for rows.Next() {
		var detail, language, firstSeen, lastSeen string
		var events, totalCount, devices int
		if err := rows.Scan(&detail, &language, &events, &totalCount, &devices, &firstSeen, &lastSeen); err != nil {
			continue
		}
		forms = append(forms, map[string]interface{}{
			"detail":      detail,
			"language":    language,
			"events":      events,
			"total_count": totalCount,
			"devices":     devices,
			"first_seen":  firstSeen,
			"last_seen":   lastSeen,
		})
	}
	// A mid-iteration driver error must not truncate the worklist silently.
	if err := rows.Err(); err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": err.Error()})
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"days":    days,
		"kind":    kind,
		"rows":    forms,
	})
}

// adminGetBarnumStats returns answer-specificity / Barnum statistics aggregated
// BY FEATURE (screen / chat type) for the Stellar Vault dashboard. Read-only,
// gated by the admin_email + admin_secret query-param pattern. Optional ?days=N
// limits the window (default 30; days=0 → all time).
func adminGetBarnumStats(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    adminEmail := r.URL.Query().Get("admin_email")
    adminSecret := r.URL.Query().Get("admin_secret")

    if !isAdminEmail(adminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }
    if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid admin secret"})
        return
    }
    if analyticsDB == nil {
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Analytics database not initialized"})
        return
    }

    days := 30
    if d := r.URL.Query().Get("days"); d != "" {
        if n, err := strconv.Atoi(d); err == nil && n >= 0 {
            days = n
        }
    }

    const selectSQL = `
        SELECT feature,
               COUNT(*)                                          AS answers,
               COALESCE(SUM(judged), 0)                          AS judged,
               COALESCE(SUM(corrected), 0)                       AS corrected,
               COALESCE(AVG(specificity), 0)                     AS avg_spec,
               COALESCE(SUM(barnum_found), 0)                    AS found,
               COALESCE(SUM(barnum_found - barnum_after), 0)     AS fixed,
               COALESCE(SUM(barnum_after), 0)                    AS remaining,
               COALESCE(SUM(barnum_symbolic), 0)                 AS symbolic,
               COALESCE(SUM(CASE WHEN barnum_found > 0 THEN 1 ELSE 0 END), 0) AS generic_answers
        FROM barnum_stats`

    var rows *sql.Rows
    var err error
    if days > 0 {
        rows, err = analyticsDB.Query(selectSQL+`
        WHERE created_at >= datetime('now', ?)
        GROUP BY feature ORDER BY answers DESC`, fmt.Sprintf("-%d days", days))
    } else {
        rows, err = analyticsDB.Query(selectSQL + `
        GROUP BY feature ORDER BY answers DESC`)
    }
    if err != nil {
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": err.Error()})
        return
    }
    defer rows.Close()

    byFeature := []map[string]interface{}{}
    var totAnswers, totJudged, totCorrected, totFound, totFixed, totRemaining, totSymbolic, totGeneric int
    var specWeighted float64

    for rows.Next() {
        var feature string
        var answers, judged, corrected, found, fixed, remaining, symbolic, generic int
        var avgSpec float64
        if err := rows.Scan(&feature, &answers, &judged, &corrected, &avgSpec, &found, &fixed, &remaining, &symbolic, &generic); err != nil {
            continue
        }
        judgeRate, genericRate := 0.0, 0.0
        if answers > 0 {
            judgeRate = float64(judged) / float64(answers)
            genericRate = float64(generic) / float64(answers)
        }
        byFeature = append(byFeature, map[string]interface{}{
            "feature":          feature,
            "answers":          answers,
            "judged":           judged,
            "judge_rate":       judgeRate,
            "corrected":        corrected,
            "avg_specificity":  avgSpec,
            "barnum_found":     found,
            "barnum_fixed":     fixed,
            "barnum_remaining": remaining,
            "barnum_symbolic":  symbolic,
            "generic_answers":  generic,
            "generic_rate":     genericRate,
        })
        totAnswers += answers
        totJudged += judged
        totCorrected += corrected
        totFound += found
        totFixed += fixed
        totRemaining += remaining
        totSymbolic += symbolic
        totGeneric += generic
        specWeighted += avgSpec * float64(answers)
    }

    avgSpecificity := 0.0
    if totAnswers > 0 {
        avgSpecificity = specWeighted / float64(totAnswers)
    }

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":    true,
        "days":       days,
        "by_feature": byFeature,
        "totals": map[string]interface{}{
            "answers":          totAnswers,
            "judged":           totJudged,
            "corrected":        totCorrected,
            "barnum_found":     totFound,
            "barnum_fixed":     totFixed,
            "barnum_remaining": totRemaining,
            "barnum_symbolic":  totSymbolic,
            "generic_answers":  totGeneric,
            "avg_specificity":  avgSpecificity,
        },
    })
}

// Admin endpoint to get analytics data
func adminGetAnalytics(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Get admin credentials from query params
    adminEmail := r.URL.Query().Get("admin_email")
    adminSecret := r.URL.Query().Get("admin_secret")

    if !isAdminEmail(adminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid admin secret",
        })
        return
    }

    if analyticsDB == nil {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Analytics database not initialized",
        })
        return
    }

    // Get current month and year
    now := time.Now()
    currentMonth := now.Format("2006-01")
    currentYear := now.Format("2006")

    // Total calls this month (astrolog)
    var astrologMonthly int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls WHERE call_type = 'astrolog' AND strftime('%Y-%m', created_at) = ?`, currentMonth).Scan(&astrologMonthly)

    // Total calls this year (astrolog)
    var astrologYearly int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls WHERE call_type = 'astrolog' AND strftime('%Y', created_at) = ?`, currentYear).Scan(&astrologYearly)

    // Total calls this month (chatgpt)
    var chatgptMonthly int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls WHERE call_type = 'chatgpt' AND strftime('%Y-%m', created_at) = ?`, currentMonth).Scan(&chatgptMonthly)

    // Total calls this year (chatgpt)
    var chatgptYearly int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls WHERE call_type = 'chatgpt' AND strftime('%Y', created_at) = ?`, currentYear).Scan(&chatgptYearly)

    // Unique users this month
    var uniqueUsersMonthly int
    analyticsDB.QueryRow(`SELECT COUNT(DISTINCT device_id) FROM api_calls WHERE strftime('%Y-%m', created_at) = ?`, currentMonth).Scan(&uniqueUsersMonthly)

    // Unique users this year
    var uniqueUsersYearly int
    analyticsDB.QueryRow(`SELECT COUNT(DISTINCT device_id) FROM api_calls WHERE strftime('%Y', created_at) = ?`, currentYear).Scan(&uniqueUsersYearly)

    // Average astrolog calls per user this month
    var avgAstrologMonthly float64
    if uniqueUsersMonthly > 0 {
        avgAstrologMonthly = float64(astrologMonthly) / float64(uniqueUsersMonthly)
    }

    // Average chatgpt calls per user this month
    var avgChatgptMonthly float64
    if uniqueUsersMonthly > 0 {
        avgChatgptMonthly = float64(chatgptMonthly) / float64(uniqueUsersMonthly)
    }

    // Average astrolog calls per user this year
    var avgAstrologYearly float64
    if uniqueUsersYearly > 0 {
        avgAstrologYearly = float64(astrologYearly) / float64(uniqueUsersYearly)
    }

    // Average chatgpt calls per user this year
    var avgChatgptYearly float64
    if uniqueUsersYearly > 0 {
        avgChatgptYearly = float64(chatgptYearly) / float64(uniqueUsersYearly)
    }

    // Max astrolog calls by a single user (all time)
    var maxAstrologUser string
    var maxAstrologCalls int
    analyticsDB.QueryRow(`SELECT device_id, COUNT(*) as cnt FROM api_calls WHERE call_type = 'astrolog' GROUP BY device_id ORDER BY cnt DESC LIMIT 1`).Scan(&maxAstrologUser, &maxAstrologCalls)

    // Max chatgpt calls by a single user (all time)
    var maxChatgptUser string
    var maxChatgptCalls int
    analyticsDB.QueryRow(`SELECT device_id, COUNT(*) as cnt FROM api_calls WHERE call_type = 'chatgpt' GROUP BY device_id ORDER BY cnt DESC LIMIT 1`).Scan(&maxChatgptUser, &maxChatgptCalls)

    // Monthly breakdown for last 12 months
    rows, err := analyticsDB.Query(`
        SELECT strftime('%Y-%m', created_at) as month,
               SUM(CASE WHEN call_type = 'astrolog' THEN 1 ELSE 0 END) as astrolog_calls,
               SUM(CASE WHEN call_type = 'chatgpt' THEN 1 ELSE 0 END) as chatgpt_calls,
               COUNT(DISTINCT device_id) as unique_users
        FROM api_calls
        WHERE created_at >= date('now', '-12 months')
        GROUP BY month
        ORDER BY month DESC
    `)

    var monthlyData []map[string]interface{}
    if err == nil {
        defer rows.Close()
        for rows.Next() {
            var month string
            var astrologCalls, chatgptCalls, users int
            if err := rows.Scan(&month, &astrologCalls, &chatgptCalls, &users); err == nil {
                monthlyData = append(monthlyData, map[string]interface{}{
                    "month":          month,
                    "astrolog_calls": astrologCalls,
                    "chatgpt_calls":  chatgptCalls,
                    "unique_users":   users,
                })
            }
        }
    }

    // Model usage breakdown (for ChatGPT)
    modelRows, err := analyticsDB.Query(`
        SELECT model, COUNT(*) as cnt
        FROM api_calls
        WHERE call_type = 'chatgpt' AND model IS NOT NULL AND model != ''
        GROUP BY model
        ORDER BY cnt DESC
    `)

    var modelUsage []map[string]interface{}
    if err == nil {
        defer modelRows.Close()
        for modelRows.Next() {
            var model string
            var cnt int
            if err := modelRows.Scan(&model, &cnt); err == nil {
                modelUsage = append(modelUsage, map[string]interface{}{
                    "model": model,
                    "count": cnt,
                })
            }
        }
    }

    // Total all-time stats
    var totalAstrolog, totalChatgpt, totalUniqueUsers int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls WHERE call_type = 'astrolog'`).Scan(&totalAstrolog)
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls WHERE call_type = 'chatgpt'`).Scan(&totalChatgpt)
    analyticsDB.QueryRow(`SELECT COUNT(DISTINCT device_id) FROM api_calls`).Scan(&totalUniqueUsers)

    // ============================================================
    // EVENT ANALYTICS (from analytics_events table)
    // ============================================================

    // Total events this month
    var eventsMonthly int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM analytics_events WHERE strftime('%Y-%m', created_at) = ?`, currentMonth).Scan(&eventsMonthly)

    // Total events this year
    var eventsYearly int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM analytics_events WHERE strftime('%Y', created_at) = ?`, currentYear).Scan(&eventsYearly)

    // Unique users from events this month
    var eventUsersMonthly int
    analyticsDB.QueryRow(`SELECT COUNT(DISTINCT device_id) FROM analytics_events WHERE strftime('%Y-%m', created_at) = ?`, currentMonth).Scan(&eventUsersMonthly)

    // Event type breakdown (this month)
    eventTypeRows, err := analyticsDB.Query(`
        SELECT event_type, COUNT(*) as cnt
        FROM analytics_events
        WHERE strftime('%Y-%m', created_at) = ?
        GROUP BY event_type
        ORDER BY cnt DESC
    `, currentMonth)

    var eventTypes []map[string]interface{}
    if err == nil {
        defer eventTypeRows.Close()
        for eventTypeRows.Next() {
            var eventType string
            var cnt int
            if err := eventTypeRows.Scan(&eventType, &cnt); err == nil {
                eventTypes = append(eventTypes, map[string]interface{}{
                    "event_type": eventType,
                    "count":      cnt,
                })
            }
        }
    }

    // Top event names (this month)
    eventNameRows, err := analyticsDB.Query(`
        SELECT event_name, COUNT(*) as cnt
        FROM analytics_events
        WHERE strftime('%Y-%m', created_at) = ?
        GROUP BY event_name
        ORDER BY cnt DESC
        LIMIT 20
    `, currentMonth)

    var topEvents []map[string]interface{}
    if err == nil {
        defer eventNameRows.Close()
        for eventNameRows.Next() {
            var eventName string
            var cnt int
            if err := eventNameRows.Scan(&eventName, &cnt); err == nil {
                topEvents = append(topEvents, map[string]interface{}{
                    "event_name": eventName,
                    "count":      cnt,
                })
            }
        }
    }

    // Platform breakdown (this month)
    platformRows, err := analyticsDB.Query(`
        SELECT COALESCE(platform, 'unknown') as platform, COUNT(*) as cnt
        FROM analytics_events
        WHERE strftime('%Y-%m', created_at) = ?
        GROUP BY platform
        ORDER BY cnt DESC
    `, currentMonth)

    var platforms []map[string]interface{}
    if err == nil {
        defer platformRows.Close()
        for platformRows.Next() {
            var platform string
            var cnt int
            if err := platformRows.Scan(&platform, &cnt); err == nil {
                platforms = append(platforms, map[string]interface{}{
                    "platform": platform,
                    "count":    cnt,
                })
            }
        }
    }

    // Total all-time events
    var totalEvents int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM analytics_events`).Scan(&totalEvents)

    // ============================================================
    // TOKEN USAGE STATISTICS (for cost analysis)
    // ============================================================

    // Token totals this month
    var monthlyPromptTokens, monthlyCompletionTokens, monthlyTotalTokens int64
    analyticsDB.QueryRow(`
        SELECT COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(total_tokens), 0)
        FROM api_calls WHERE call_type = 'chatgpt' AND strftime('%Y-%m', created_at) = ?
    `, currentMonth).Scan(&monthlyPromptTokens, &monthlyCompletionTokens, &monthlyTotalTokens)

    // Token totals this year
    var yearlyPromptTokens, yearlyCompletionTokens, yearlyTotalTokens int64
    analyticsDB.QueryRow(`
        SELECT COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(total_tokens), 0)
        FROM api_calls WHERE call_type = 'chatgpt' AND strftime('%Y', created_at) = ?
    `, currentYear).Scan(&yearlyPromptTokens, &yearlyCompletionTokens, &yearlyTotalTokens)

    // Token usage by model (this month)
    tokenModelRows, err := analyticsDB.Query(`
        SELECT model,
               COUNT(*) as calls,
               COALESCE(SUM(prompt_tokens), 0) as prompt_tokens,
               COALESCE(SUM(completion_tokens), 0) as completion_tokens,
               COALESCE(SUM(total_tokens), 0) as total_tokens,
               COALESCE(SUM(cached_tokens), 0) as cached_tokens
        FROM api_calls
        WHERE call_type = 'chatgpt' AND model IS NOT NULL AND model != ''
          AND strftime('%Y-%m', created_at) = ?
        GROUP BY model
        ORDER BY total_tokens DESC
    `, currentMonth)

    var tokenByModel []map[string]interface{}
    if err == nil {
        defer tokenModelRows.Close()
        for tokenModelRows.Next() {
            var model string
            var calls int
            var promptToks, completionToks, totalToks, cachedToks int64
            if err := tokenModelRows.Scan(&model, &calls, &promptToks, &completionToks, &totalToks, &cachedToks); err == nil {
                // Calculate estimated cost with cached token discount
                // For historical records where cached_tokens=0, estimate ~50% cached
                if cachedToks == 0 && promptToks > 0 {
                    cachedToks = promptToks / 2
                }
                regularInput := promptToks - cachedToks
                if regularInput < 0 {
                    regularInput = 0
                }
                var estimatedCost float64
                switch model {
                case "gpt-6-luna":
                    // Uncached input at the cache-write rate — see financeTokenCostUSD (finance.go).
                    estimatedCost = (float64(regularInput)*0.125 + float64(cachedToks)*0.01) / 1000000 + float64(completionToks)*0.50/1000000
                case "gpt-4.1":
                    estimatedCost = (float64(regularInput)*2.00 + float64(cachedToks)*0.50) / 1000000 + float64(completionToks)*8.00/1000000
                case "gpt-4.1-mini":
                    estimatedCost = (float64(regularInput)*0.40 + float64(cachedToks)*0.10) / 1000000 + float64(completionToks)*1.60/1000000
                case "gpt-4.1-nano":
                    estimatedCost = (float64(regularInput)*0.10 + float64(cachedToks)*0.025) / 1000000 + float64(completionToks)*0.40/1000000
                case "gpt-4o":
                    estimatedCost = (float64(regularInput)*2.50 + float64(cachedToks)*1.25) / 1000000 + float64(completionToks)*10.00/1000000
                case "gpt-4o-mini":
                    estimatedCost = (float64(regularInput)*0.15 + float64(cachedToks)*0.075) / 1000000 + float64(completionToks)*0.60/1000000
                case "o1":
                    estimatedCost = (float64(regularInput)*15.00 + float64(cachedToks)*7.50) / 1000000 + float64(completionToks)*60.00/1000000
                case "o1-mini":
                    estimatedCost = (float64(regularInput)*1.10 + float64(cachedToks)*0.55) / 1000000 + float64(completionToks)*4.40/1000000
                default:
                    estimatedCost = (float64(regularInput)*0.40 + float64(cachedToks)*0.10) / 1000000 + float64(completionToks)*1.60/1000000
                }

                tokenByModel = append(tokenByModel, map[string]interface{}{
                    "model":             model,
                    "calls":             calls,
                    "prompt_tokens":     promptToks,
                    "completion_tokens": completionToks,
                    "total_tokens":      totalToks,
                    "estimated_cost":    fmt.Sprintf("$%.4f", estimatedCost),
                })
            }
        }
    }

    // Daily token usage for last 7 days
    dailyTokenRows, err := analyticsDB.Query(`
        SELECT date(created_at) as day,
               COUNT(*) as calls,
               COALESCE(SUM(prompt_tokens), 0) as prompt_tokens,
               COALESCE(SUM(completion_tokens), 0) as completion_tokens,
               COALESCE(SUM(total_tokens), 0) as total_tokens
        FROM api_calls
        WHERE call_type = 'chatgpt' AND created_at >= date('now', '-7 days')
        GROUP BY day
        ORDER BY day DESC
    `)

    var dailyTokens []map[string]interface{}
    if err == nil {
        defer dailyTokenRows.Close()
        for dailyTokenRows.Next() {
            var day string
            var calls int
            var promptToks, completionToks, totalToks int64
            if err := dailyTokenRows.Scan(&day, &calls, &promptToks, &completionToks, &totalToks); err == nil {
                dailyTokens = append(dailyTokens, map[string]interface{}{
                    "date":              day,
                    "calls":             calls,
                    "prompt_tokens":     promptToks,
                    "completion_tokens": completionToks,
                    "total_tokens":      totalToks,
                })
            }
        }
    }

    // Database size info
    var dbPageCount, dbPageSize int
    analyticsDB.QueryRow(`SELECT page_count, page_size FROM pragma_page_count(), pragma_page_size()`).Scan(&dbPageCount, &dbPageSize)
    dbSizeBytes := dbPageCount * dbPageSize

    // Count of aggregated monthly records
    var monthlyAggregateCount int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls_monthly`).Scan(&monthlyAggregateCount)

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success": true,
        "current_period": map[string]interface{}{
            "month": currentMonth,
            "year":  currentYear,
        },
        "monthly": map[string]interface{}{
            "astrolog_calls":     astrologMonthly,
            "chatgpt_calls":      chatgptMonthly,
            "unique_users":       uniqueUsersMonthly,
            "avg_astrolog_per_user": fmt.Sprintf("%.2f", avgAstrologMonthly),
            "avg_chatgpt_per_user":  fmt.Sprintf("%.2f", avgChatgptMonthly),
        },
        "yearly": map[string]interface{}{
            "astrolog_calls":     astrologYearly,
            "chatgpt_calls":      chatgptYearly,
            "unique_users":       uniqueUsersYearly,
            "avg_astrolog_per_user": fmt.Sprintf("%.2f", avgAstrologYearly),
            "avg_chatgpt_per_user":  fmt.Sprintf("%.2f", avgChatgptYearly),
        },
        "all_time": map[string]interface{}{
            "total_astrolog_calls": totalAstrolog,
            "total_chatgpt_calls":  totalChatgpt,
            "total_unique_users":   totalUniqueUsers,
        },
        "max_usage": map[string]interface{}{
            "astrolog": map[string]interface{}{
                "device_id": maxAstrologUser,
                "calls":     maxAstrologCalls,
            },
            "chatgpt": map[string]interface{}{
                "device_id": maxChatgptUser,
                "calls":     maxChatgptCalls,
            },
        },
        "monthly_breakdown": monthlyData,
        "model_usage":       modelUsage,
        "events": map[string]interface{}{
            "monthly": map[string]interface{}{
                "total_events":  eventsMonthly,
                "unique_users":  eventUsersMonthly,
            },
            "yearly": map[string]interface{}{
                "total_events": eventsYearly,
            },
            "all_time": map[string]interface{}{
                "total_events": totalEvents,
            },
            "event_types":    eventTypes,
            "top_events":     topEvents,
            "platforms":      platforms,
        },
        "token_usage": map[string]interface{}{
            "monthly": map[string]interface{}{
                "prompt_tokens":     monthlyPromptTokens,
                "completion_tokens": monthlyCompletionTokens,
                "total_tokens":      monthlyTotalTokens,
            },
            "yearly": map[string]interface{}{
                "prompt_tokens":     yearlyPromptTokens,
                "completion_tokens": yearlyCompletionTokens,
                "total_tokens":      yearlyTotalTokens,
            },
            "by_model":    tokenByModel,
            "daily_usage": dailyTokens,
        },
        "database": map[string]interface{}{
            "size_bytes":              dbSizeBytes,
            "size_mb":                 fmt.Sprintf("%.2f", float64(dbSizeBytes)/1024/1024),
            "monthly_aggregate_count": monthlyAggregateCount,
            "retention_months":        12,
        },
    })
}

// Admin endpoint to get API calls for a specific user/device
func adminGetUserCalls(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    // Get admin credentials from query params
    adminEmail := r.URL.Query().Get("admin_email")
    adminSecret := r.URL.Query().Get("admin_secret")
    deviceId := r.URL.Query().Get("device_id")
    userEmail := r.URL.Query().Get("user_email") // Email of the user to look up

    if !isAdminEmail(adminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid admin secret",
        })
        return
    }

    // Get login history from main database (by email)
    var loginHistory []map[string]interface{}
    if userEmail != "" {
        loginRows, err := db.Query(`
            SELECT device_id, device_info, logged_in_at
            FROM login_history
            WHERE email = ?
            ORDER BY logged_in_at DESC
            LIMIT 50
        `, userEmail)
        if err == nil {
            defer loginRows.Close()
            for loginRows.Next() {
                var loginDeviceId sql.NullString
                var deviceInfo sql.NullString
                var loggedInAt string
                if err := loginRows.Scan(&loginDeviceId, &deviceInfo, &loggedInAt); err == nil {
                    loginHistory = append(loginHistory, map[string]interface{}{
                        "device_id":    loginDeviceId.String,
                        "device_info":  deviceInfo.String,
                        "logged_in_at": loggedInAt,
                    })
                }
            }
        }
    }

    // If no device_id provided but we have login history, return just that
    if deviceId == "" {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success":       true,
            "calls":         []interface{}{},
            "login_history": loginHistory,
            "summary": map[string]interface{}{
                "total_astrolog": 0,
                "total_chatgpt":  0,
                "total_calls":    0,
                "login_count":    len(loginHistory),
            },
        })
        return
    }

    if analyticsDB == nil {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success":       false,
            "error":         "Analytics database not initialized",
            "login_history": loginHistory,
        })
        return
    }

    // Get the last 100 API calls for this device
    rows, err := analyticsDB.Query(`
        SELECT call_type, model, created_at
        FROM api_calls
        WHERE device_id = ?
        ORDER BY created_at DESC
        LIMIT 100
    `, deviceId)

    if err != nil {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success":       false,
            "error":         "Database query error",
            "login_history": loginHistory,
        })
        return
    }
    defer rows.Close()

    var calls []map[string]interface{}
    for rows.Next() {
        var callType string
        var model sql.NullString
        var createdAt string
        if err := rows.Scan(&callType, &model, &createdAt); err == nil {
            call := map[string]interface{}{
                "call_type": callType,
                "timestamp": createdAt,
            }
            if model.Valid {
                call["model"] = model.String
            } else {
                call["model"] = ""
            }
            calls = append(calls, call)
        }
    }

    // Get summary stats for this user
    var totalAstrolog, totalChatgpt int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls WHERE device_id = ? AND call_type = 'astrolog'`, deviceId).Scan(&totalAstrolog)
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls WHERE device_id = ? AND call_type = 'chatgpt'`, deviceId).Scan(&totalChatgpt)

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":       true,
        "calls":         calls,
        "login_history": loginHistory,
        "summary": map[string]interface{}{
            "total_astrolog": totalAstrolog,
            "total_chatgpt":  totalChatgpt,
            "total_calls":    totalAstrolog + totalChatgpt,
            "login_count":    len(loginHistory),
        },
    })
}

// Admin endpoint to get aggregated model usage per user
func adminModelUsageByUser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	adminEmail := r.URL.Query().Get("admin_email")
	adminSecret := r.URL.Query().Get("admin_secret")

	if !isAdminEmail(adminEmail) {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Unauthorized",
		})
		return
	}

	if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Invalid admin secret",
		})
		return
	}

	if analyticsDB == nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Analytics database not initialized",
		})
		return
	}

	// Step 1: Build email -> set of device_ids mapping from both users table and login_history
	emailDevices := make(map[string]map[string]bool)
	emailInfo := make(map[string]map[string]interface{})

	userRows, err := db.Query(`SELECT email, subscription_type, is_super, current_device_id FROM users`)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to query users",
		})
		return
	}
	defer userRows.Close()

	for userRows.Next() {
		var email, subType string
		var isSuper int
		var deviceId sql.NullString
		if err := userRows.Scan(&email, &subType, &isSuper, &deviceId); err == nil {
			if _, ok := emailDevices[email]; !ok {
				emailDevices[email] = make(map[string]bool)
			}
			if deviceId.Valid && deviceId.String != "" {
				emailDevices[email][deviceId.String] = true
			}
			emailInfo[email] = map[string]interface{}{
				"subscription_type": subType,
				"is_super":          isSuper == 1,
			}
		}
	}

	// Also gather device_ids from login_history
	loginRows, err := db.Query(`SELECT DISTINCT email, device_id FROM login_history WHERE device_id IS NOT NULL AND device_id != ''`)
	if err == nil {
		defer loginRows.Close()
		for loginRows.Next() {
			var email, deviceId string
			if err := loginRows.Scan(&email, &deviceId); err == nil {
				if _, ok := emailDevices[email]; !ok {
					emailDevices[email] = make(map[string]bool)
				}
				emailDevices[email][deviceId] = true
			}
		}
	}

	// Build reverse mapping: device_id -> emails
	deviceToEmails := make(map[string][]string)
	for email, devices := range emailDevices {
		for deviceId := range devices {
			deviceToEmails[deviceId] = append(deviceToEmails[deviceId], email)
		}
	}

	// Step 2: Get all api_calls grouped by device_id and model
	allModels := make(map[string]bool)
	modelCategories := make(map[string]string) // model -> category (call_type)
	emailModelCounts := make(map[string]map[string]int)
	emailTotals := make(map[string]int)
	globalModelTotals := make(map[string]int)

	callRows, err := analyticsDB.Query(`
		SELECT device_id, call_type, COALESCE(model, 'unknown') as model, COUNT(*) as cnt
		FROM api_calls
		GROUP BY device_id, call_type, model
	`)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to query api calls",
		})
		return
	}
	defer callRows.Close()

	for callRows.Next() {
		var deviceId, callType, model string
		var cnt int
		if err := callRows.Scan(&deviceId, &callType, &model, &cnt); err == nil {
			allModels[model] = true
			modelCategories[model] = callType
			globalModelTotals[model] += cnt

			// Attribute to all emails associated with this device
			emails := deviceToEmails[deviceId]
			for _, email := range emails {
				if _, ok := emailModelCounts[email]; !ok {
					emailModelCounts[email] = make(map[string]int)
				}
				emailModelCounts[email][model] += cnt
				emailTotals[email] += cnt
			}
		}
	}

	// Step 3: Build sorted result
	type userUsage struct {
		Email   string
		Type    string
		IsSuper bool
		Models  map[string]int
		Total   int
	}

	var userUsages []userUsage
	for email, models := range emailModelCounts {
		subType := "free"
		isSuper := false
		if info, ok := emailInfo[email]; ok {
			if st, ok := info["subscription_type"].(string); ok {
				subType = st
			}
			if is, ok := info["is_super"].(bool); ok {
				isSuper = is
			}
		}
		userUsages = append(userUsages, userUsage{
			Email:   email,
			Type:    subType,
			IsSuper: isSuper,
			Models:  models,
			Total:   emailTotals[email],
		})
	}

	sort.Slice(userUsages, func(i, j int) bool {
		return userUsages[i].Total > userUsages[j].Total
	})

	// Build model list sorted by global usage descending
	modelList := make([]string, 0, len(allModels))
	for m := range allModels {
		modelList = append(modelList, m)
	}
	sort.Slice(modelList, func(i, j int) bool {
		return globalModelTotals[modelList[i]] > globalModelTotals[modelList[j]]
	})

	// Build response
	usersResult := make([]map[string]interface{}, len(userUsages))
	for i, u := range userUsages {
		usersResult[i] = map[string]interface{}{
			"email":    u.Email,
			"type":     u.Type,
			"is_super": u.IsSuper,
			"models":   u.Models,
			"total":    u.Total,
		}
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":          true,
		"users":            usersResult,
		"models":           modelList,
		"model_totals":     globalModelTotals,
		"model_categories": modelCategories,
		"total_users":      len(userUsages),
	})
}

// Admin endpoint to run analytics cleanup/aggregation manually
func adminAnalyticsCleanup(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    adminEmail := r.URL.Query().Get("admin_email")
    adminSecret := r.URL.Query().Get("admin_secret")
    retentionStr := r.URL.Query().Get("retention_months")

    if !isAdminEmail(adminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid admin secret",
        })
        return
    }

    if analyticsDB == nil {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Analytics database not initialized",
        })
        return
    }

    // Default to 12 months retention
    retentionMonths := 12
    if retentionStr != "" {
        if months, err := strconv.Atoi(retentionStr); err == nil && months > 0 {
            retentionMonths = months
        }
    }

    // Get stats before cleanup
    var beforeCount int
    var beforeSizeBytes int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls`).Scan(&beforeCount)
    analyticsDB.QueryRow(`SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()`).Scan(&beforeSizeBytes)

    // Run cleanup
    cleanupOldAnalyticsData(retentionMonths)

    // Get stats after cleanup
    var afterCount int
    var afterSizeBytes int
    var aggregateCount int
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls`).Scan(&afterCount)
    analyticsDB.QueryRow(`SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()`).Scan(&afterSizeBytes)
    analyticsDB.QueryRow(`SELECT COUNT(*) FROM api_calls_monthly`).Scan(&aggregateCount)

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":          true,
        "retention_months": retentionMonths,
        "before": map[string]interface{}{
            "record_count": beforeCount,
            "size_mb":      fmt.Sprintf("%.2f", float64(beforeSizeBytes)/1024/1024),
        },
        "after": map[string]interface{}{
            "record_count":    afterCount,
            "size_mb":         fmt.Sprintf("%.2f", float64(afterSizeBytes)/1024/1024),
            "aggregate_count": aggregateCount,
        },
        "records_removed": beforeCount - afterCount,
    })
}

// Admin endpoint to view historical aggregated data
func adminGetHistoricalData(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    adminEmail := r.URL.Query().Get("admin_email")
    adminSecret := r.URL.Query().Get("admin_secret")

    if !isAdminEmail(adminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid admin secret",
        })
        return
    }

    if analyticsDB == nil {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Analytics database not initialized",
        })
        return
    }

    // Get aggregated historical data
    rows, err := analyticsDB.Query(`
        SELECT year_month, call_type, model,
               SUM(total_calls) as calls,
               SUM(total_prompt_tokens) as prompt_tokens,
               SUM(total_completion_tokens) as completion_tokens,
               SUM(total_tokens) as total_tokens
        FROM api_calls_monthly
        GROUP BY year_month, call_type, model
        ORDER BY year_month DESC, call_type, model
    `)

    if err != nil {
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Database query error",
        })
        return
    }
    defer rows.Close()

    var data []map[string]interface{}
    for rows.Next() {
        var yearMonth, callType string
        var model sql.NullString
        var calls int
        var promptTokens, completionTokens, totalTokens int64

        if err := rows.Scan(&yearMonth, &callType, &model, &calls, &promptTokens, &completionTokens, &totalTokens); err == nil {
            entry := map[string]interface{}{
                "year_month":        yearMonth,
                "call_type":         callType,
                "calls":             calls,
                "prompt_tokens":     promptTokens,
                "completion_tokens": completionTokens,
                "total_tokens":      totalTokens,
            }
            if model.Valid {
                entry["model"] = model.String
            } else {
                entry["model"] = ""
            }
            data = append(data, entry)
        }
    }

    // Summary by month
    summaryRows, err := analyticsDB.Query(`
        SELECT year_month,
               SUM(total_calls) as calls,
               SUM(total_prompt_tokens) as prompt_tokens,
               SUM(total_completion_tokens) as completion_tokens,
               SUM(total_tokens) as total_tokens,
               COUNT(DISTINCT device_id) as unique_users
        FROM api_calls_monthly
        GROUP BY year_month
        ORDER BY year_month DESC
    `)

    var monthlySummary []map[string]interface{}
    if err == nil {
        defer summaryRows.Close()
        for summaryRows.Next() {
            var yearMonth string
            var calls, uniqueUsers int
            var promptTokens, completionTokens, totalTokens int64

            if err := summaryRows.Scan(&yearMonth, &calls, &promptTokens, &completionTokens, &totalTokens, &uniqueUsers); err == nil {
                monthlySummary = append(monthlySummary, map[string]interface{}{
                    "year_month":        yearMonth,
                    "total_calls":       calls,
                    "unique_users":      uniqueUsers,
                    "prompt_tokens":     promptTokens,
                    "completion_tokens": completionTokens,
                    "total_tokens":      totalTokens,
                })
            }
        }
    }

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":         true,
        "data":            data,
        "monthly_summary": monthlySummary,
    })
}

// Admin endpoint: YooKassa renewal funnel.
// Counts impressions (server told a client to surface external renewal),
// unique exposed users, and conversions (purchase_history rows with
// store='yookassa') over a time window. Conversion rate is paid_users
// over exposed_users.
func adminRenewalFunnel(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    adminEmail := r.URL.Query().Get("admin_email")
    adminSecret := r.URL.Query().Get("admin_secret")
    if !isAdminEmail(adminEmail) {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Unauthorized"})
        return
    }
    if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": "Invalid admin secret"})
        return
    }

    days := r.URL.Query().Get("days")
    if days == "" {
        days = "30"
    }
    daysInt, err := strconv.Atoi(days)
    if err != nil || daysInt < 1 || daysInt > 3650 {
        daysInt = 30
    }
    since := time.Now().AddDate(0, 0, -daysInt)

    var impressions, exposedUsers int
    if analyticsDB != nil {
        analyticsDB.QueryRow(`SELECT COUNT(*), COUNT(DISTINCT email) FROM renewal_impressions WHERE shown_at >= ?`,
            since.Format("2006-01-02 15:04:05")).Scan(&impressions, &exposedUsers)
    }

    var paidUsers int
    db.QueryRow(`SELECT COUNT(DISTINCT email) FROM purchase_history WHERE store = 'yookassa' AND purchase_date >= ?`,
        since.Format("2006-01-02 15:04:05")).Scan(&paidUsers)

    var conversionRate float64
    if exposedUsers > 0 {
        conversionRate = float64(paidUsers) / float64(exposedUsers)
    }

    json.NewEncoder(w).Encode(map[string]interface{}{
        "success":          true,
        "window_days":      daysInt,
        "since":            since.Format(time.RFC3339),
        "impressions":      impressions,
        "exposed_users":    exposedUsers,
        "paid_users":       paidUsers,
        "conversion_rate":  conversionRate,
        "note":             "exposed_users = distinct emails that saw external renewal CTA. paid_users = distinct emails that purchased via YooKassa. conversion_rate = paid_users / exposed_users.",
    })
}

// Admin endpoint to download the main database (requires 2FA verification code)
func adminDownloadDB(w http.ResponseWriter, r *http.Request) {
    // Get admin credentials from query params
    adminEmail := r.URL.Query().Get("admin_email")
    adminSecret := r.URL.Query().Get("admin_secret")
    verificationCode := r.URL.Query().Get("verification_code")

    if !isAdminEmail(adminEmail) {
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Unauthorized",
        })
        return
    }

    if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(http.StatusForbidden)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid admin secret",
        })
        return
    }

    // Verify the email code (2FA required)
    if verificationCode == "" {
        w.Header().Set("Content-Type", "application/json")
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Verification code required",
        })
        return
    }

    var codeID int
    var expiresAt time.Time
    err := db.QueryRow(`SELECT id, expires_at FROM auth_codes WHERE email = ? AND code = ? AND used = 0`,
        adminEmail, verificationCode).Scan(&codeID, &expiresAt)
    if err != nil {
        w.Header().Set("Content-Type", "application/json")
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Invalid or expired verification code",
        })
        return
    }

    if time.Now().After(expiresAt) {
        w.Header().Set("Content-Type", "application/json")
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Verification code has expired",
        })
        return
    }

    // Mark code as used
    db.Exec(`UPDATE auth_codes SET used = 1 WHERE id = ?`, codeID)

    // Read database file
    dbPath := "./users.db"
    data, err := os.ReadFile(dbPath)
    if err != nil {
        w.Header().Set("Content-Type", "application/json")
        log.Printf("Error reading database file: %v", err)
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success": false,
            "error":   "Failed to read database file",
        })
        return
    }

    // Generate filename with timestamp
    timestamp := time.Now().Format("2006-01-02_15-04-05")
    filename := fmt.Sprintf("astrolytix_backup_%s.db", timestamp)

    log.Printf("✅ Admin %s downloaded database backup", adminEmail)

    // Send file as download
    w.Header().Set("Content-Type", "application/x-sqlite3")
    w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
    w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
    w.Write(data)
}

// Admin endpoint to get detailed usage report by email and date (requires 2FA verification code)
func adminUsageReport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	adminEmail := r.URL.Query().Get("admin_email")
	adminSecret := r.URL.Query().Get("admin_secret")
	verificationCode := r.URL.Query().Get("verification_code")

	if !isAdminEmail(adminEmail) {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Unauthorized",
		})
		return
	}

	if ADMIN_SECRET_KEY != "" && adminSecret != ADMIN_SECRET_KEY {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Invalid admin secret",
		})
		return
	}

	// Verify the email code (2FA required)
	if verificationCode == "" {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Verification code required",
		})
		return
	}

	var codeID int
	var expiresAt time.Time
	err := db.QueryRow(`SELECT id, expires_at FROM auth_codes WHERE email = ? AND code = ? AND used = 0`,
		adminEmail, verificationCode).Scan(&codeID, &expiresAt)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Invalid or expired verification code",
		})
		return
	}

	if time.Now().After(expiresAt) {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Verification code has expired",
		})
		return
	}

	// Mark code as used
	db.Exec(`UPDATE auth_codes SET used = 1 WHERE id = ?`, codeID)

	if analyticsDB == nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Analytics database not initialized",
		})
		return
	}

	// Parse query params
	startDate := r.URL.Query().Get("start_date")
	endDate := r.URL.Query().Get("end_date")
	period := r.URL.Query().Get("period")
	if period == "" {
		period = "daily"
	}

	// Step 1: Build email -> set of device_ids mapping
	emailDevices := make(map[string]map[string]bool)
	emailInfo := make(map[string]map[string]interface{})

	userRows, err := db.Query(`SELECT email, subscription_type, is_super, current_device_id FROM users`)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to query users",
		})
		return
	}
	defer userRows.Close()

	for userRows.Next() {
		var email, subType string
		var isSuper int
		var deviceId sql.NullString
		if err := userRows.Scan(&email, &subType, &isSuper, &deviceId); err == nil {
			if _, ok := emailDevices[email]; !ok {
				emailDevices[email] = make(map[string]bool)
			}
			if deviceId.Valid && deviceId.String != "" {
				emailDevices[email][deviceId.String] = true
			}
			emailInfo[email] = map[string]interface{}{
				"subscription_type": subType,
				"is_super":          isSuper == 1,
			}
		}
	}

	// Also gather device_ids from login_history
	loginRows, err := db.Query(`SELECT DISTINCT email, device_id FROM login_history WHERE device_id IS NOT NULL AND device_id != ''`)
	if err == nil {
		defer loginRows.Close()
		for loginRows.Next() {
			var email, deviceId string
			if err := loginRows.Scan(&email, &deviceId); err == nil {
				if _, ok := emailDevices[email]; !ok {
					emailDevices[email] = make(map[string]bool)
				}
				emailDevices[email][deviceId] = true
			}
		}
	}

	// Build reverse mapping: device_id -> emails
	deviceToEmails := make(map[string][]string)
	for email, devices := range emailDevices {
		for deviceId := range devices {
			deviceToEmails[deviceId] = append(deviceToEmails[deviceId], email)
		}
	}

	// Step 2: Query api_calls grouped by device_id, date, call_type, model with token sums
	dateFormat := "date(created_at)"
	if period == "monthly" {
		dateFormat = "strftime('%Y-%m', created_at)"
	}

	query := fmt.Sprintf(`
		SELECT device_id, %s as period_date, call_type, COALESCE(model, 'unknown') as model,
		       COUNT(*) as cnt,
		       SUM(COALESCE(prompt_tokens, 0)) as prompt_toks,
		       SUM(COALESCE(completion_tokens, 0)) as completion_toks,
		       SUM(COALESCE(total_tokens, 0)) as total_toks
		FROM api_calls
		WHERE 1=1
	`, dateFormat)

	var args []interface{}
	if startDate != "" {
		query += " AND date(created_at) >= ?"
		args = append(args, startDate)
	}
	if endDate != "" {
		query += " AND date(created_at) <= ?"
		args = append(args, endDate)
	}
	query += fmt.Sprintf(" GROUP BY device_id, %s, call_type, model ORDER BY period_date", dateFormat)

	callRows, err := analyticsDB.Query(query, args...)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to query api calls: " + err.Error(),
		})
		return
	}
	defer callRows.Close()

	// Step 3: Aggregate data per email per date
	type dailyEntry struct {
		Calls           int
		AstrologCalls   int
		ChatgptCalls    int
		PromptTokens    int64
		CompletionTokens int64
		TotalTokens     int64
		Models          map[string]int
	}

	type emailData struct {
		TotalCalls       int
		AstrologCalls    int
		ChatgptCalls     int
		PromptTokens     int64
		CompletionTokens int64
		TotalTokens      int64
		ModelsUsed       map[string]int
		Daily            map[string]*dailyEntry
	}

	emailStats := make(map[string]*emailData)

	// Also track by-date aggregates
	type dateAggregate struct {
		TotalCalls       int
		UniqueUsers      map[string]bool
		PromptTokens     int64
		CompletionTokens int64
		TotalTokens      int64
	}
	dateStats := make(map[string]*dateAggregate)

	for callRows.Next() {
		var deviceId, periodDate, callType, model string
		var cnt int
		var promptToks, completionToks, totalToks int64
		if err := callRows.Scan(&deviceId, &periodDate, &callType, &model, &cnt, &promptToks, &completionToks, &totalToks); err != nil {
			continue
		}

		emails := deviceToEmails[deviceId]
		for _, email := range emails {
			if _, ok := emailStats[email]; !ok {
				emailStats[email] = &emailData{
					ModelsUsed: make(map[string]int),
					Daily:      make(map[string]*dailyEntry),
				}
			}
			ed := emailStats[email]
			ed.TotalCalls += cnt
			ed.PromptTokens += promptToks
			ed.CompletionTokens += completionToks
			ed.TotalTokens += totalToks
			ed.ModelsUsed[model] += cnt

			if callType == "astrolog" {
				ed.AstrologCalls += cnt
			} else {
				ed.ChatgptCalls += cnt
			}

			if _, ok := ed.Daily[periodDate]; !ok {
				ed.Daily[periodDate] = &dailyEntry{Models: make(map[string]int)}
			}
			day := ed.Daily[periodDate]
			day.Calls += cnt
			day.PromptTokens += promptToks
			day.CompletionTokens += completionToks
			day.TotalTokens += totalToks
			day.Models[model] += cnt
			if callType == "astrolog" {
				day.AstrologCalls += cnt
			} else {
				day.ChatgptCalls += cnt
			}

			// Track date aggregates
			if _, ok := dateStats[periodDate]; !ok {
				dateStats[periodDate] = &dateAggregate{UniqueUsers: make(map[string]bool)}
			}
			dateStats[periodDate].UniqueUsers[email] = true
		}

		// Date aggregates (count once per device, not per email)
		if _, ok := dateStats[periodDate]; !ok {
			dateStats[periodDate] = &dateAggregate{UniqueUsers: make(map[string]bool)}
		}
		dateStats[periodDate].TotalCalls += cnt
		dateStats[periodDate].PromptTokens += promptToks
		dateStats[periodDate].CompletionTokens += completionToks
		dateStats[periodDate].TotalTokens += totalToks
	}

	// Helper: estimate cost based on model pricing (updated 2026-06)
	// cachedToks = cached input tokens (cheaper rate); promptToks includes cachedToks
	// For historical records where cached_tokens=0, estimate ~50% of input as cached
	estimateCost := func(model string, promptToks, completionToks, cachedToks int64) float64 {
		// If no cached data tracked, estimate that ~50% of prompt tokens were cached
		// (based on observed ratio from OpenAI billing data)
		if cachedToks == 0 && promptToks > 0 {
			cachedToks = promptToks / 2
		}
		regularInput := promptToks - cachedToks
		if regularInput < 0 {
			regularInput = 0
		}
		switch model {
		case "gpt-6-luna":
			// Uncached input at the cache-write rate — see financeTokenCostUSD (finance.go).
			return (float64(regularInput)*0.125 + float64(cachedToks)*0.01) / 1000000 + float64(completionToks)*0.50/1000000
		case "gpt-4.1":
			return (float64(regularInput)*2.00 + float64(cachedToks)*0.50) / 1000000 + float64(completionToks)*8.00/1000000
		case "gpt-4.1-mini":
			return (float64(regularInput)*0.40 + float64(cachedToks)*0.10) / 1000000 + float64(completionToks)*1.60/1000000
		case "gpt-4.1-nano":
			return (float64(regularInput)*0.10 + float64(cachedToks)*0.025) / 1000000 + float64(completionToks)*0.40/1000000
		case "gpt-4o":
			return (float64(regularInput)*2.50 + float64(cachedToks)*1.25) / 1000000 + float64(completionToks)*10.00/1000000
		case "gpt-4o-mini":
			return (float64(regularInput)*0.15 + float64(cachedToks)*0.075) / 1000000 + float64(completionToks)*0.60/1000000
		case "o1":
			return (float64(regularInput)*15.00 + float64(cachedToks)*7.50) / 1000000 + float64(completionToks)*60.00/1000000
		case "o1-mini":
			return (float64(regularInput)*1.10 + float64(cachedToks)*0.55) / 1000000 + float64(completionToks)*4.40/1000000
		default:
			return (float64(regularInput)*0.40 + float64(cachedToks)*0.10) / 1000000 + float64(completionToks)*1.60/1000000
		}
	}

	// Step 4: We need per-model token breakdown for cost. Re-query per email won't work since we aggregated.
	// Instead, query model-level token breakdown per device per date for cost estimation.
	costQuery := fmt.Sprintf(`
		SELECT device_id, %s as period_date, COALESCE(model, 'unknown') as model,
		       SUM(COALESCE(prompt_tokens, 0)) as prompt_toks,
		       SUM(COALESCE(completion_tokens, 0)) as completion_toks,
		       SUM(COALESCE(cached_tokens, 0)) as cached_toks
		FROM api_calls
		WHERE 1=1
	`, dateFormat)

	var costArgs []interface{}
	if startDate != "" {
		costQuery += " AND date(created_at) >= ?"
		costArgs = append(costArgs, startDate)
	}
	if endDate != "" {
		costQuery += " AND date(created_at) <= ?"
		costArgs = append(costArgs, endDate)
	}
	costQuery += fmt.Sprintf(" GROUP BY device_id, %s, model", dateFormat)

	costRows, err := analyticsDB.Query(costQuery, costArgs...)

	// email -> total cost, email -> date -> cost
	emailCost := make(map[string]float64)
	emailDailyCost := make(map[string]map[string]float64)
	dateCost := make(map[string]float64)

	if err == nil {
		defer costRows.Close()
		for costRows.Next() {
			var deviceId, periodDate, model string
			var promptToks, completionToks, cachedToks int64
			if err := costRows.Scan(&deviceId, &periodDate, &model, &promptToks, &completionToks, &cachedToks); err != nil {
				continue
			}
			cost := estimateCost(model, promptToks, completionToks, cachedToks)

			emails := deviceToEmails[deviceId]
			for _, email := range emails {
				emailCost[email] += cost
				if _, ok := emailDailyCost[email]; !ok {
					emailDailyCost[email] = make(map[string]float64)
				}
				emailDailyCost[email][periodDate] += cost
			}
			dateCost[periodDate] += cost
		}
	}

	// Step 5: Build response
	// by_user array
	type userResult struct {
		Email string
		Total int
	}
	var userOrder []userResult
	for email, ed := range emailStats {
		userOrder = append(userOrder, userResult{Email: email, Total: ed.TotalCalls})
	}
	sort.Slice(userOrder, func(i, j int) bool {
		return userOrder[i].Total > userOrder[j].Total
	})

	var byUser []map[string]interface{}
	var grandTotalCalls int
	var grandTotalTokens int64
	var grandTotalCost float64
	uniqueEmails := make(map[string]bool)

	for _, ur := range userOrder {
		email := ur.Email
		ed := emailStats[email]
		uniqueEmails[email] = true

		subType := "free"
		isSuper := false
		if info, ok := emailInfo[email]; ok {
			if st, ok := info["subscription_type"].(string); ok {
				subType = st
			}
			if is, ok := info["is_super"].(bool); ok {
				isSuper = is
			}
		}

		// Build daily breakdown sorted by date
		var dates []string
		for d := range ed.Daily {
			dates = append(dates, d)
		}
		sort.Strings(dates)

		var dailyArr []map[string]interface{}
		for _, d := range dates {
			day := ed.Daily[d]
			dayCost := float64(0)
			if dc, ok := emailDailyCost[email]; ok {
				dayCost = dc[d]
			}
			dailyArr = append(dailyArr, map[string]interface{}{
				"date":             d,
				"calls":            day.Calls,
				"astrolog_calls":   day.AstrologCalls,
				"chatgpt_calls":    day.ChatgptCalls,
				"prompt_tokens":    day.PromptTokens,
				"completion_tokens": day.CompletionTokens,
				"tokens":           day.TotalTokens,
				"cost":             fmt.Sprintf("$%.4f", dayCost),
			})
		}

		byUser = append(byUser, map[string]interface{}{
			"email":             email,
			"type":              subType,
			"is_super":          isSuper,
			"total_calls":       ed.TotalCalls,
			"astrolog_calls":    ed.AstrologCalls,
			"chatgpt_calls":     ed.ChatgptCalls,
			"prompt_tokens":     ed.PromptTokens,
			"completion_tokens": ed.CompletionTokens,
			"total_tokens":      ed.TotalTokens,
			"estimated_cost":    fmt.Sprintf("$%.4f", emailCost[email]),
			"models_used":       ed.ModelsUsed,
			"daily":             dailyArr,
		})
	}

	// Grand totals are counted ONCE PER DEVICE, not once per email. A device
	// shared across multiple accounts (e.g. via login_history) maps to several
	// emails; summing emailCost/emailStats over those emails multi-counts the
	// same usage. dateStats/dateCost are accumulated per device row, so they are
	// the de-duplicated source of truth (and also include devices that aren't
	// linked to any email).
	for _, ds := range dateStats {
		grandTotalCalls += ds.TotalCalls
		grandTotalTokens += ds.TotalTokens
	}
	for _, c := range dateCost {
		grandTotalCost += c
	}

	// by_date array
	var dateKeys []string
	for d := range dateStats {
		dateKeys = append(dateKeys, d)
	}
	sort.Strings(dateKeys)

	var byDate []map[string]interface{}
	for _, d := range dateKeys {
		ds := dateStats[d]
		byDate = append(byDate, map[string]interface{}{
			"date":         d,
			"total_calls":  ds.TotalCalls,
			"unique_users": len(ds.UniqueUsers),
			"tokens":       ds.TotalTokens,
			"cost":         fmt.Sprintf("$%.4f", dateCost[d]),
		})
	}

	log.Printf("✅ Admin %s generated usage report (%d users, %d dates)", adminEmail, len(byUser), len(byDate))

	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"report": map[string]interface{}{
			"by_user": byUser,
			"by_date": byDate,
			"totals": map[string]interface{}{
				"calls":  grandTotalCalls,
				"users":  len(uniqueEmails),
				"tokens": grandTotalTokens,
				"cost":   fmt.Sprintf("$%.4f", grandTotalCost),
			},
			"period":     period,
			"start_date": startDate,
			"end_date":   endDate,
		},
	})
}

// Admin endpoint to proxy OpenAI Costs & Usage APIs (key is never stored)
func adminOpenAICosts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	var reqBody struct {
		AdminEmail    string `json:"admin_email"`
		AdminSecret   string `json:"admin_secret"`
		OpenAIKey     string `json:"openai_admin_key"`
		StartDate     string `json:"start_date"`
		EndDate       string `json:"end_date"`
	}

	if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Invalid request body",
		})
		return
	}

	if !isAdminEmail(reqBody.AdminEmail) {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Unauthorized",
		})
		return
	}

	if ADMIN_SECRET_KEY != "" && reqBody.AdminSecret != ADMIN_SECRET_KEY {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Invalid admin secret",
		})
		return
	}

	if reqBody.OpenAIKey == "" {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "OpenAI admin API key is required",
		})
		return
	}

	// Parse date range (default: last 30 days)
	endTime := time.Now()
	startTime := endTime.AddDate(0, 0, -30)

	if reqBody.StartDate != "" {
		if t, err := time.Parse("2006-01-02", reqBody.StartDate); err == nil {
			startTime = t
		}
	}
	if reqBody.EndDate != "" {
		if t, err := time.Parse("2006-01-02", reqBody.EndDate); err == nil {
			endTime = t.Add(24 * time.Hour) // include the end date
		}
	}

	startUnix := startTime.Unix()
	endUnix := endTime.Unix()

	client := &http.Client{Timeout: 30 * time.Second}

	// Helper to fetch paginated OpenAI API data
	fetchOpenAI := func(baseURL string, extraParams string) ([]json.RawMessage, error) {
		var allBuckets []json.RawMessage
		nextPage := ""

		for {
			url := fmt.Sprintf("%s?start_time=%d&end_time=%d&bucket_width=1d&limit=30",
				baseURL, startUnix, endUnix)
			if extraParams != "" {
				url += "&" + extraParams
			}
			if nextPage != "" {
				url += "&page=" + nextPage
			}

			req, err := http.NewRequest("GET", url, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+reqBody.OpenAIKey)
			req.Header.Set("Content-Type", "application/json")

			resp, err := client.Do(req)
			if err != nil {
				return nil, fmt.Errorf("request failed: %v", err)
			}

			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				return nil, fmt.Errorf("failed to read response: %v", err)
			}

			if resp.StatusCode != 200 {
				// Parse and sanitize error — never leak API key in response
				var errObj struct {
					Error interface{} `json:"error"`
				}
				errMsg := ""
				if json.Unmarshal(body, &errObj) == nil {
					switch e := errObj.Error.(type) {
					case string:
						errMsg = e
					case map[string]interface{}:
						if msg, ok := e["message"].(string); ok {
							errMsg = msg
						}
					}
				}
				switch resp.StatusCode {
				case 401:
					return nil, fmt.Errorf("Invalid API key. Use an Admin key (sk-admin-...) from platform.openai.com > API Keys")
				case 403:
					if strings.Contains(errMsg, "api.usage.read") {
						return nil, fmt.Errorf("Key missing 'api.usage.read' scope. Edit your key at platform.openai.com > API Keys and enable Usage read permission (or use a key with All permissions)")
					}
					return nil, fmt.Errorf("Access denied (403). Your key needs admin/usage permissions")
				default:
					if errMsg != "" {
						return nil, fmt.Errorf("OpenAI error (%d): %s", resp.StatusCode, errMsg)
					}
					return nil, fmt.Errorf("OpenAI error (HTTP %d)", resp.StatusCode)
				}
			}

			var page struct {
				Data     []json.RawMessage `json:"data"`
				HasMore  bool              `json:"has_more"`
				NextPage string            `json:"next_page"`
			}
			if err := json.Unmarshal(body, &page); err != nil {
				return nil, fmt.Errorf("failed to parse response: %v", err)
			}

			allBuckets = append(allBuckets, page.Data...)
			if !page.HasMore || page.NextPage == "" {
				break
			}
			nextPage = page.NextPage
		}
		return allBuckets, nil
	}

	// Fetch Costs API
	costsBuckets, costsErr := fetchOpenAI("https://api.openai.com/v1/organization/costs", "")

	// Fetch Usage API (completions, grouped by model)
	usageBuckets, usageErr := fetchOpenAI("https://api.openai.com/v1/organization/usage/completions", "group_by[]=model")

	if costsErr != nil && usageErr != nil {
		// Both failed — show the more useful error (they're usually the same)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   costsErr.Error(),
		})
		return
	}

	// Parse costs data into daily breakdown
	type dailyCost struct {
		Date      string             `json:"date"`
		Total     float64            `json:"total"`
		ByModel   map[string]float64 `json:"by_model"`
	}

	costsByDate := make(map[string]*dailyCost)
	var totalActualCost float64

	if costsErr == nil {
		log.Printf("📊 Costs API returned %d buckets", len(costsBuckets))
		for i, raw := range costsBuckets {
			if i == 0 {
				// Log first bucket raw for debugging
				log.Printf("📊 Costs bucket[0] raw: %s", string(raw))
			}
			// Try flexible parsing — amount could be struct or number
			var bucket map[string]interface{}
			if err := json.Unmarshal(raw, &bucket); err != nil {
				log.Printf("📊 Costs bucket parse error: %v", err)
				continue
			}
			startTimeVal, _ := bucket["start_time"].(float64)
			date := time.Unix(int64(startTimeVal), 0).UTC().Format("2006-01-02")
			if _, ok := costsByDate[date]; !ok {
				costsByDate[date] = &dailyCost{Date: date, ByModel: make(map[string]float64)}
			}

			results, ok := bucket["results"].([]interface{})
			if !ok {
				log.Printf("📊 Costs bucket has no results array, keys: %v", func() []string {
					keys := make([]string, 0, len(bucket))
					for k := range bucket { keys = append(keys, k) }
					return keys
				}())
				continue
			}
			for _, r := range results {
				result, ok := r.(map[string]interface{})
				if !ok {
					continue
				}
				lineItem, _ := result["line_item"].(string)
				var costValue float64
				// Handle amount as struct {value, currency} or as direct number
				switch amt := result["amount"].(type) {
				case map[string]interface{}:
					costValue, _ = amt["value"].(float64)
				case float64:
					costValue = amt
				}
				costsByDate[date].Total += costValue
				costsByDate[date].ByModel[lineItem] += costValue
				totalActualCost += costValue
			}
		}
		log.Printf("📊 Costs parsed: %d dates, total=$%.4f", len(costsByDate), totalActualCost)
	}

	// Parse usage data into daily + model breakdown
	type dailyUsage struct {
		Date          string         `json:"date"`
		InputTokens   int64          `json:"input_tokens"`
		OutputTokens  int64          `json:"output_tokens"`
		Requests      int64          `json:"requests"`
		ByModel       map[string]map[string]int64 `json:"by_model"`
	}

	usageByDate := make(map[string]*dailyUsage)
	modelTotals := make(map[string]map[string]int64) // model -> {input_tokens, output_tokens, requests}
	var totalInputTokens, totalOutputTokens, totalRequests int64

	if usageErr == nil {
		for _, raw := range usageBuckets {
			var bucket struct {
				StartTime int64 `json:"start_time"`
				Results   []struct {
					InputTokens       int64  `json:"input_tokens"`
					InputCachedTokens int64  `json:"input_cached_tokens"`
					OutputTokens      int64  `json:"output_tokens"`
					NumModelRequests  int64  `json:"num_model_requests"`
					Model             string `json:"model"`
				} `json:"results"`
			}
			if err := json.Unmarshal(raw, &bucket); err != nil {
				continue
			}
			date := time.Unix(bucket.StartTime, 0).UTC().Format("2006-01-02")
			if _, ok := usageByDate[date]; !ok {
				usageByDate[date] = &dailyUsage{Date: date, ByModel: make(map[string]map[string]int64)}
			}
			for _, r := range bucket.Results {
				usageByDate[date].InputTokens += r.InputTokens
				usageByDate[date].OutputTokens += r.OutputTokens
				usageByDate[date].Requests += r.NumModelRequests
				totalInputTokens += r.InputTokens
				totalOutputTokens += r.OutputTokens
				totalRequests += r.NumModelRequests

				if _, ok := usageByDate[date].ByModel[r.Model]; !ok {
					usageByDate[date].ByModel[r.Model] = make(map[string]int64)
				}
				usageByDate[date].ByModel[r.Model]["input_tokens"] += r.InputTokens
				usageByDate[date].ByModel[r.Model]["cached_tokens"] += r.InputCachedTokens
				usageByDate[date].ByModel[r.Model]["output_tokens"] += r.OutputTokens
				usageByDate[date].ByModel[r.Model]["requests"] += r.NumModelRequests

				if _, ok := modelTotals[r.Model]; !ok {
					modelTotals[r.Model] = make(map[string]int64)
				}
				modelTotals[r.Model]["input_tokens"] += r.InputTokens
				modelTotals[r.Model]["cached_tokens"] += r.InputCachedTokens
				modelTotals[r.Model]["output_tokens"] += r.OutputTokens
				modelTotals[r.Model]["requests"] += r.NumModelRequests
			}
		}
	}

	// Calculate cost from Usage API tokens using per-model pricing.
	// NOTE: OpenAI's Usage API reports input_tokens as the TOTAL input, with
	// input_cached_tokens being the cached subset (billed at a discount). So
	// regular (uncached) input = inputToks - cachedToks.
	// Pricing per 1M tokens: regularInput / cachedInput / output.
	// Order matters: more specific model names MUST be checked before generic
	// ones — e.g. "gpt-4.1-mini" contains "gpt-4", so it must match first.
	estimateModelCost := func(model string, inputToks, cachedToks, outputToks int64) float64 {
		if cachedToks > inputToks {
			cachedToks = inputToks
		}
		regF := float64(inputToks-cachedToks) / 1000000.0
		cacF := float64(cachedToks) / 1000000.0
		outF := float64(outputToks) / 1000000.0
		switch {
		case strings.Contains(model, "gpt-6-luna"):
			// Uncached input at the cache-write rate — see financeTokenCostUSD (finance.go).
			return regF*0.125 + cacF*0.01 + outF*0.50
		case strings.Contains(model, "gpt-4.1-nano"):
			return regF*0.10 + cacF*0.025 + outF*0.40
		case strings.Contains(model, "gpt-4.1-mini"):
			return regF*0.40 + cacF*0.10 + outF*1.60
		case strings.Contains(model, "gpt-4.1"):
			return regF*2.00 + cacF*0.50 + outF*8.00
		case strings.Contains(model, "gpt-4o-mini"):
			return regF*0.15 + cacF*0.075 + outF*0.60
		case strings.Contains(model, "gpt-4o"):
			return regF*2.50 + cacF*1.25 + outF*10.00
		case strings.Contains(model, "gpt-4-turbo"):
			return regF*10.00 + outF*30.00
		case strings.Contains(model, "gpt-4"):
			return regF*30.00 + outF*60.00
		case strings.Contains(model, "gpt-3.5-turbo"):
			return regF*0.50 + outF*1.50
		case strings.Contains(model, "o1-mini"):
			return regF*1.10 + cacF*0.55 + outF*4.40
		case strings.Contains(model, "o1"):
			return regF*15.00 + cacF*7.50 + outF*60.00
		default:
			return regF*2.50 + cacF*1.25 + outF*10.00 // default to gpt-4o pricing
		}
	}

	var totalCalculatedCost float64
	dailyCalculatedCost := make(map[string]float64)

	// Build model summary with calculated costs
	var modelSummary []map[string]interface{}
	for model, totals := range modelTotals {
		modelCost := estimateModelCost(model, totals["input_tokens"], totals["cached_tokens"], totals["output_tokens"])
		totalCalculatedCost += modelCost
		ms := map[string]interface{}{
			"model":          model,
			"input_tokens":   totals["input_tokens"],
			"output_tokens":  totals["output_tokens"],
			"requests":       totals["requests"],
			"calculated_cost": fmt.Sprintf("$%.4f", modelCost),
		}
		modelSummary = append(modelSummary, ms)
	}

	// Calculate per-day costs from usage data
	for d, u := range usageByDate {
		for model, toks := range u.ByModel {
			dailyCalculatedCost[d] += estimateModelCost(model, toks["input_tokens"], toks["cached_tokens"], toks["output_tokens"])
		}
	}

	sort.Slice(modelSummary, func(i, j int) bool {
		ri := modelSummary[i]["requests"].(int64)
		rj := modelSummary[j]["requests"].(int64)
		return ri > rj
	})

	// Build combined daily array
	allDates := make(map[string]bool)
	for d := range costsByDate {
		allDates[d] = true
	}
	for d := range usageByDate {
		allDates[d] = true
	}

	var dateKeys []string
	for d := range allDates {
		dateKeys = append(dateKeys, d)
	}
	sort.Strings(dateKeys)

	var dailyData []map[string]interface{}
	for _, d := range dateKeys {
		entry := map[string]interface{}{"date": d}
		if c, ok := costsByDate[d]; ok {
			entry["actual_cost"] = fmt.Sprintf("$%.4f", c.Total)
			entry["actual_cost_raw"] = c.Total
			entry["cost_by_model"] = c.ByModel
		}
		if u, ok := usageByDate[d]; ok {
			entry["input_tokens"] = u.InputTokens
			entry["output_tokens"] = u.OutputTokens
			entry["requests"] = u.Requests
			entry["usage_by_model"] = u.ByModel
		}
		if cc, ok := dailyCalculatedCost[d]; ok {
			entry["calculated_cost"] = fmt.Sprintf("$%.4f", cc)
			entry["calculated_cost_raw"] = cc
		}
		dailyData = append(dailyData, entry)
	}

	log.Printf("✅ Admin %s fetched OpenAI costs (%d days, $%.4f total)", reqBody.AdminEmail, len(dailyData), totalActualCost)

	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"costs": map[string]interface{}{
			"daily":        dailyData,
			"models":       modelSummary,
			"totals": map[string]interface{}{
				"actual_cost":      fmt.Sprintf("$%.4f", totalActualCost),
				"calculated_cost":  fmt.Sprintf("$%.4f", totalCalculatedCost),
				"input_tokens":     totalInputTokens,
				"output_tokens":    totalOutputTokens,
				"requests":         totalRequests,
			},
			"start_date": startTime.Format("2006-01-02"),
			"end_date":   endTime.Add(-1 * time.Second).Format("2006-01-02"),
		},
		"errors": map[string]interface{}{
			"costs_error": func() string { if costsErr != nil { return costsErr.Error() }; return "" }(),
			"usage_error": func() string { if usageErr != nil { return usageErr.Error() }; return "" }(),
		},
	})
}

func main() {
    // CLI subcommand: send a test/manual push, then exit (no server start).
    //   ./astrolog_api send-push <device_id> "<message>" ["<title>"] ["<payload>"]
    // Reuses the same APNs path + users.db as the HTTP endpoints (see push.go).
    if len(os.Args) >= 2 && os.Args[1] == "send-push" {
        runSendPushCLI(os.Args[2:])
        return
    }
    // CLI subcommand: generate the static SEO calendar pages, then exit.
    //   ./astrolog_api seo-gen <outdir> [year ...]   (see seo.go)
    // CLI subcommands for A194 corrected answers (see fixed_answers.go).
    if len(os.Args) >= 2 && os.Args[1] == "fixed-answer-add" {
        runFixedAnswerAddCLI(os.Args[2:])
        return
    }
    if len(os.Args) >= 2 && os.Args[1] == "fixed-answer-list" {
        runFixedAnswerListCLI()
        return
    }
    if len(os.Args) >= 2 && os.Args[1] == "fixed-answer-push-due" {
        runFixedAnswerPushDueCLI(os.Args[2:])
        return
    }
    // A270: model switch watchdog report (model_watch.go), read-only DB.
    //   ./astrolog_api a270-watch [hours]   exit 3 = ТРЕВОГА
    if len(os.Args) >= 2 && os.Args[1] == "a270-watch" {
        runModelWatchCLI(os.Args[2:])
        return
    }
    if len(os.Args) >= 2 && os.Args[1] == "seo-gen" {
        runSeoGenCLI(os.Args[2:])
        return
    }

    // Initialize JWT secret (load or generate)
    if err := initJWTSecret(); err != nil {
        log.Fatalf("Failed to initialize JWT secret: %v", err)
    }

    // Initialize database
    if err := initDB(); err != nil {
        log.Fatalf("Failed to initialize database: %v", err)
    }
    defer db.Close()

    // Per-device appearance preferences (theme/colour/background/icon set),
    // surfaced per user in the Stellar Vault dashboard. Run BEFORE the
    // concurrent push-event loop so the ALTERs don't race a DB lock. The
    // handlers also call this (it self-heals if it ever fails here). See
    // appearance.go.
    ensureAppearanceSchema()

    // Per-device in-app language preference, surfaced per user and in aggregate
    // in the Stellar Vault dashboard. Same self-healing migration pattern as
    // appearance. See languages.go.
    ensureLanguageSchema()

    // Server-side notification history (C1): logs every push we send so the app
    // can fetch + merge it into its on-device history. See push.go.
    ensureNotificationHistorySchema()

    // D1 referral program: referrals table + users/purchase_history columns,
    // and the Google trial re-verification loop (catches trial→paid
    // conversions RTDN can't attribute). See referral.go.
    ensureReferralSchema()
    startGoogleTrialReverifier()
    // A105: re-verify every Google subscription near its window end + RTDN
    // silence watchdog. See google_reverify.go.
    startGoogleSubscriptionReverifier()

    // Initialize analytics database
    if err := initAnalyticsDB(); err != nil {
        log.Printf("⚠️ Warning: Analytics database failed to initialize: %v", err)
        // Continue anyway - analytics is optional
    } else {
        defer analyticsDB.Close()
    }

    // Owner's pult (A124, pult.go): own pult.db next to analytics.db; a failure
    // only disables /api/admin/pult/* (503), the server still starts.
    initPultDB()

    // Load Apple Root CA for App Store Server Notification signature verification
    initAppleRootCA()

    // Server-driven universal event pushes (New/Full Moon, slow-planet
    // ingresses, eclipses). Schema migration + background compute/deliver loop.
    // See events.go. iOS-only; targets all devices with a registered token.
    migratePushEvents()
    go pushEventLoop()
    // iOS Live Activity end pushes for the marathon countdown (see live_activity.go).
    migrateLiveActivities()
    migratePendingAnswers()
    migrateFixedAnswers()
    migrateLiveActivityStarts()
    migratePresenterJobs()
    go liveActivityEndLoop()
    go pendingAnswersLoop()
    // A203: nightly Apple expiry repair (missing windows, lapsed-but-renewed payers).
    migrateAppleExpirySyncRuns()
    startAppleExpirySyncLoop()

    router := mux.NewRouter()

    // Public endpoints (no JWT required)
    router.HandleFunc("/api/user/register", registerOrUpdateUser).Methods("POST")
    router.HandleFunc("/api/auth/refresh", refreshAccessToken).Methods("POST")
    router.HandleFunc("/api/auth/request-code", requestAuthCode).Methods("POST")
    router.HandleFunc("/api/auth/verify-code", verifyAuthCode).Methods("POST")
    router.HandleFunc("/api/auth/verify-link", verifyAuthLink).Methods("POST")

    // Analytics endpoints (public - no JWT required for event tracking)
    router.HandleFunc("/api/analytics/event", trackAnalyticsEvent).Methods("POST")
    router.HandleFunc("/api/analytics/events", trackAnalyticsEvents).Methods("POST")
    // City search for the birth place (geocode.go): public — onboarding runs
    // before login — proxied so it works where openstreetmap.org does not.
    router.HandleFunc("/api/geocode/search", geocodeSearchHandler).Methods("GET")
    router.HandleFunc("/api/geocode/reverse", geocodeReverseHandler).Methods("GET")

    // Apple App Store Server Notifications V2 (public — authenticated by Apple's
    // JWS signature, verified against the pinned Apple Root CA, not by JWT)
    router.HandleFunc("/api/apple/notifications", appleServerNotification).Methods("POST")
    router.HandleFunc("/api/google/notifications", googlePlayNotification).Methods("POST")

    // Admin-only one-time backfill of past purchases via App Store Server API
    // (auth by ADMIN_SECRET_KEY in the request body)
    router.HandleFunc("/api/admin/appstore-backfill", appleBackfillHandler).Methods("POST")
    router.HandleFunc("/api/admin/expiry-sync", expirySyncHandler).Methods("POST")

    // Protected endpoints (JWT required)
    router.HandleFunc("/api/astrolog", jwtAuthMiddleware(calculateChart)).Methods("POST")
    router.HandleFunc("/api/transit-year", jwtAuthMiddleware(calculateTransitYear)).Methods("POST")
    router.HandleFunc("/api/transit-multi-year", jwtAuthMiddleware(calculateTransitMultiYear)).Methods("POST")
    router.HandleFunc("/api/chatgpt", jwtAuthMiddleware(formerSubscriberGate(chatGPTProxy))).Methods("POST")
    router.HandleFunc("/api/tts", jwtAuthMiddleware(formerSubscriberGate(ttsHandler))).Methods("POST") // voice for share highlights / presenters (tts.go)
    router.HandleFunc("/api/speech/tts", jwtAuthMiddleware(formerSubscriberGate(speechTTSHandler))).Methods("POST") // Azure F0 voices for chat answers (speech.go)
    router.HandleFunc("/api/speech/stt", jwtAuthMiddleware(formerSubscriberGate(speechSTTHandler))).Methods("POST") // voice messages → text (speech.go)
    router.HandleFunc("/api/admin/speech-usage", adminGuardMiddleware(adminGetSpeechUsage)).Methods("GET")
    router.HandleFunc("/api/presenter/video/lookup", jwtAuthMiddleware(presenterVideoLookupHandler)).Methods("POST") // ready-made presenter videos (presenter_video.go)
    router.HandleFunc("/api/presenter/video", jwtAuthMiddleware(presenterVideoHandler)).Methods("GET")
    router.HandleFunc("/api/presenter/jobs", jwtAuthMiddleware(formerSubscriberGate(presenterJobCreateHandler))).Methods("POST") // videos on request, rendered by the Mac node (presenter_jobs.go)
    router.HandleFunc("/api/presenter/jobs/{id}", jwtAuthMiddleware(presenterJobStatusHandler)).Methods("GET")
    router.HandleFunc("/api/presenter/jobs/{id}/cancel", jwtAuthMiddleware(presenterJobCancelHandler)).Methods("POST")
    router.HandleFunc("/api/presenter/node/claim", presenterNodeAuth(presenterNodeClaimHandler)).Methods("POST")
    router.HandleFunc("/api/presenter/node/audio", presenterNodeAuth(presenterNodeAudioHandler)).Methods("GET")
    router.HandleFunc("/api/presenter/node/result", presenterNodeAuth(presenterNodeResultHandler)).Methods("PUT")
    router.HandleFunc("/api/presenter/node/fail", presenterNodeAuth(presenterNodeFailHandler)).Methods("POST")
    router.HandleFunc("/api/presenter/node/video", presenterNodeAuth(presenterNodeVideoHandler)).Methods("PUT")
    router.HandleFunc("/api/voice/status", jwtAuthMiddleware(voiceStatusHandler)).Methods("GET")  // the «phone» (voice.go)
    router.HandleFunc("/api/voice/ticket", jwtAuthMiddleware(formerSubscriberGate(voiceTicketHandler))).Methods("POST")
    router.HandleFunc("/api/voice/usage", jwtAuthMiddleware(voiceUsageHandler)).Methods("POST")
    router.HandleFunc("/api/voice/purchase", jwtAuthMiddleware(voicePurchaseHandler)).Methods("POST") // minute packs (consumables)
    router.HandleFunc("/api/app/latest", appLatestHandler).Methods("GET") // latest released app version (app_latest.go)
    router.HandleFunc("/api/events/ingresses", jwtAuthMiddleware(ingressManifestHandler)).Methods("GET") // planet sign changes for the push overlay (ingress_manifest.go)
    startRadioCallCleanup() // call audio 30 days, texts 12 months (radio_call.go, privacy policy)
    // listener calls on Astrolytix Radio (radio_call.go, owner 14.10.2026)
    router.HandleFunc("/api/radio/call/status", jwtAuthMiddleware(radioCallStatusHandler)).Methods("GET")
    router.HandleFunc("/api/radio/call/consent", jwtAuthMiddleware(radioCallConsentHandler)).Methods("POST")
    router.HandleFunc("/api/radio/call/start", jwtAuthMiddleware(radioCallStartHandler)).Methods("POST")
    router.HandleFunc("/api/radio/call/jobs", radioCallJobsHandler).Methods("GET")             // Mac worker (X-Radio-Worker)
    router.HandleFunc("/api/radio/call/jobs/{job}", radioCallJobDoneHandler).Methods("POST")   // Mac worker upload
    router.HandleFunc("/api/radio/call/{id}/intro", jwtAuthMiddleware(formerSubscriberGate(radioCallIntroHandler))).Methods("POST")
    router.HandleFunc("/api/radio/call/{id}/question", jwtAuthMiddleware(formerSubscriberGate(radioCallQuestionHandler))).Methods("POST")
    router.HandleFunc("/api/radio/call/{id}/hangup", jwtAuthMiddleware(radioCallHangupHandler)).Methods("POST")
    router.HandleFunc("/api/radio/call/{id}", jwtAuthMiddleware(radioCallGetHandler)).Methods("GET")
    // «voice message from a listener» archive + Stellar Vault radio panel (radio_mailbag.go, CALL-IN.md stage 4)
    startRadioMailbag()
    router.HandleFunc("/api/admin/radio/calls", adminGuardMiddleware(adminRadioCalls)).Methods("GET")
    router.HandleFunc("/api/admin/radio/mailbag", adminGuardMiddleware(adminRadioMailbag)).Methods("GET")
    router.HandleFunc("/api/admin/radio/mailbag/{id}/delete", adminGuardMiddleware(adminRadioMailbagDelete)).Methods("POST")
    router.HandleFunc("/api/admin/radio/switches", adminGuardMiddleware(adminRadioSwitches)).Methods("GET", "POST")
    // owner's pult (A124, pult.go): shell page without auth, data under the admin guard
    registerPultRoutes(router)
    router.HandleFunc("/api/chatgpt-stream", jwtAuthMiddleware(formerSubscriberGate(chatGPTStreamProxy))).Methods("POST")
    // A45 (01.12.2026): a large chat body in ≤3 KB parts for networks that stall
    // after 4 KB; the joined body goes to the unchanged handlers (chat_parts.go).
    router.HandleFunc("/api/chatgpt-parts", jwtAuthMiddleware(chatGPTPartUpload)).Methods("POST") // only stores bytes; the gate is on the finish routes
    router.HandleFunc("/api/chatgpt-stream/parts", jwtAuthMiddleware(formerSubscriberGate(chatGPTPartsFinish(chatGPTStreamProxy)))).Methods("POST")
    router.HandleFunc("/api/chatgpt/parts", jwtAuthMiddleware(formerSubscriberGate(chatGPTPartsFinish(chatGPTProxy)))).Methods("POST")
    // resume replays a buffer — no model call, so no formerSubscriberGate (the
    // gate's pinned route list is "handlers that reach a paid model").
    router.HandleFunc("/api/chatgpt-stream/resume", jwtAuthMiddleware(chatGPTStreamResume)).Methods("GET")
    // late delivery (pending_answers.go): what is waiting, and "got it" by checksum — no model call
    router.HandleFunc("/api/chatgpt-stream/pending", jwtAuthMiddleware(chatGPTPendingAnswers)).Methods("GET")
    router.HandleFunc("/api/chatgpt-stream/ack", jwtAuthMiddleware(chatGPTAckAnswer)).Methods("POST")
    router.HandleFunc("/api/ai/fixed-answer", jwtAuthMiddleware(fixedAnswerGet)).Methods("GET")
    router.HandleFunc("/api/ai/fixed-answer/ack", jwtAuthMiddleware(fixedAnswerAck)).Methods("POST")
    router.HandleFunc("/api/barnum/report", jwtAuthMiddleware(barnumReport)).Methods("POST")
    router.HandleFunc("/api/ai/guard/report", jwtAuthMiddleware(aiGuardReport)).Methods("POST")
    // De-identified guard corpus for hallucination triage (guard_corpus.go).
    router.HandleFunc("/api/ai/guard/corpus", jwtAuthMiddleware(guardCorpusReport)).Methods("POST")
    // Arbiter: second-model cross-check of an answer (arbiter.go).
    router.HandleFunc("/api/ai/arbiter", jwtAuthMiddleware(formerSubscriberGate(arbiterReview))).Methods("POST")
    router.HandleFunc("/api/user/info", jwtAuthMiddleware(getUserInfo)).Methods("GET")
    router.HandleFunc("/api/user/purchases", jwtAuthMiddleware(recordPurchase)).Methods("POST")
    router.HandleFunc("/api/user/purchases", jwtAuthMiddleware(getPurchaseHistory)).Methods("GET")
    router.HandleFunc("/api/user/devices", jwtAuthMiddleware(listDevices)).Methods("GET")
    router.HandleFunc("/api/user/devices/logout", jwtAuthMiddleware(logoutDevices)).Methods("POST")
    router.HandleFunc("/api/user/data", jwtAuthMiddleware(deleteUserData)).Methods("DELETE")
    // Store this device's APNs push token (see push.go)
    router.HandleFunc("/api/user/push-token", jwtAuthMiddleware(registerPushToken)).Methods("POST")
    // Marathon Live Activity: register the activity's push token + deadline so
    // the server ends the Lock-Screen countdown at midnight (see live_activity.go)
    router.HandleFunc("/api/user/live-activity", jwtAuthMiddleware(registerLiveActivity)).Methods("POST")
    router.HandleFunc("/api/user/live-activity", jwtAuthMiddleware(cancelLiveActivity)).Methods("DELETE")
    router.HandleFunc("/api/user/live-activity/schedule", jwtAuthMiddleware(scheduleLiveActivity)).Methods("POST")
    // Store this device's four appearance preferences (see appearance.go)
    router.HandleFunc("/api/user/appearance", jwtAuthMiddleware(setAppearanceParams)).Methods("POST")
    // Store this device's in-app language preference (see languages.go)
    router.HandleFunc("/api/user/language", jwtAuthMiddleware(setLanguage)).Methods("POST")
    // Accumulate per-screen time spent by this device (see screentime.go)
    router.HandleFunc("/api/user/screen-time", jwtAuthMiddleware(setScreenTime)).Methods("POST")
    // TikTok "share your horoscope video" — per-user OAuth + Direct Post proxy (see tiktok.go)
    router.HandleFunc("/api/tiktok/exchange", jwtAuthMiddleware(tiktokExchange)).Methods("POST")
    router.HandleFunc("/api/tiktok/account", jwtAuthMiddleware(tiktokAccountStatus)).Methods("GET")
    router.HandleFunc("/api/tiktok/account", jwtAuthMiddleware(tiktokDisconnect)).Methods("DELETE")
    router.HandleFunc("/api/tiktok/creator-info", jwtAuthMiddleware(tiktokCreatorInfo)).Methods("GET")
    router.HandleFunc("/api/tiktok/publish/init", jwtAuthMiddleware(tiktokPublishInit)).Methods("POST")
    router.HandleFunc("/api/tiktok/publish/status", jwtAuthMiddleware(tiktokPublishStatus)).Methods("GET")
    // Fetch server-sent push notifications so the app can merge them into its
    // on-device history (see push.go — C1)
    router.HandleFunc("/api/user/notification-history", jwtAuthMiddleware(getUserNotificationHistory)).Methods("GET")

    // T2.B partner invite endpoints
    router.HandleFunc("/api/invites/create", jwtAuthMiddleware(createInvite)).Methods("POST")
    router.HandleFunc("/api/invites/{hash}", getInvite).Methods("GET")

    // D1 referral program (see referral.go). /r/{code} is the public landing
    // page for recipients without the app — needs an nginx location for /r/.
    router.HandleFunc("/api/referral/info", jwtAuthMiddleware(referralInfo)).Methods("GET")
    router.HandleFunc("/api/referral/claim", jwtAuthMiddleware(referralClaim)).Methods("POST")
    router.HandleFunc("/r/{code}", referralLandingPage).Methods("GET")
    // Website consultant chat (see web_chat.go). Public on purpose — site
    // visitors have no account; origin check + limits live in the handlers.
    router.HandleFunc("/api/chat/message", webChat.handleMessage).Methods("POST")
    router.HandleFunc("/api/chat/history", webChat.handleHistory).Methods("GET")
    // Natal chart facts for the «Your Chart» radio (see chart_facts.go).
    // Bearer JWT from the app goes through jwtAuthMiddleware inside the
    // handler; without Authorization only astrolytix.com origins, IP-limited.
    router.HandleFunc("/api/chart-facts", chartFactsSvc.handle).Methods("POST")
    // «Your Chart» radio playlist (see radio_playlist.go): same access as
    // /api/chart-facts. Catalog inserts are public, served from the TTS
    // cache only for sha1 keys listed in RADIO_DIR/cat/index.json.
    router.HandleFunc("/api/radio/your-chart", radioSvc.handle).Methods("POST")
    router.HandleFunc("/api/radio/cat/{sha1}", radioSvc.handleCat).Methods("GET", "HEAD")

    // Bot endpoints (BOT_API_SECRET required - no 2FA)
    router.HandleFunc("/api/bot/check-email", botCheckEmail).Methods("GET")
    router.HandleFunc("/api/bot/grant-subscription", botGrantSubscription).Methods("POST")

    // Admin endpoints (admin email + secret + verification code required)
    // adminGuardMiddleware: per-IP rate limit + lockout after 5 failed
    // attempts/15min; ADMIN_ALLOWED_IPS env bypasses the limiter.
    router.HandleFunc("/api/admin/request-code", adminGuardMiddleware(adminRequestCode)).Methods("POST")
    router.HandleFunc("/api/admin/grant-subscription", adminGuardMiddleware(adminGrantSubscription)).Methods("POST")
    router.HandleFunc("/api/admin/cancel-subscription", adminGuardMiddleware(adminCancelSubscription)).Methods("POST")
    router.HandleFunc("/api/admin/users", adminGuardMiddleware(adminListUsers)).Methods("GET")
    router.HandleFunc("/api/admin/device-sharing", adminGuardMiddleware(adminDeviceSharing)).Methods("GET")
    router.HandleFunc("/api/admin/toggle-super", adminGuardMiddleware(adminToggleSuper)).Methods("POST")
    router.HandleFunc("/api/admin/analytics", adminGuardMiddleware(adminGetAnalytics)).Methods("GET")
    router.HandleFunc("/api/admin/barnum-stats", adminGuardMiddleware(adminGetBarnumStats)).Methods("GET")
    router.HandleFunc("/api/admin/ai-guard-stats", adminGuardMiddleware(adminGetGuardStats)).Methods("GET")
    router.HandleFunc("/api/admin/guard-forms", adminGuardMiddleware(adminGetGuardForms)).Methods("GET")
    router.HandleFunc("/api/admin/guard-corpus", adminGuardMiddleware(adminGetGuardCorpus)).Methods("GET")
    router.HandleFunc("/api/admin/guard-corpus-summary", adminGuardMiddleware(adminGetGuardCorpusSummary)).Methods("GET")
    router.HandleFunc("/api/admin/arbiter", adminGuardMiddleware(adminGetArbiter)).Methods("GET")
    router.HandleFunc("/api/admin/user-calls", adminGuardMiddleware(adminGetUserCalls)).Methods("GET")
    router.HandleFunc("/api/admin/user-appearance", adminGuardMiddleware(adminGetUserAppearance)).Methods("GET")
    router.HandleFunc("/api/admin/user-languages", adminGuardMiddleware(adminGetUserLanguages)).Methods("GET")
    router.HandleFunc("/api/admin/screen-time", adminGuardMiddleware(adminGetScreenTime)).Methods("GET")
    router.HandleFunc("/api/admin/analytics-cleanup", adminGuardMiddleware(adminAnalyticsCleanup)).Methods("POST")
    router.HandleFunc("/api/admin/historical-data", adminGuardMiddleware(adminGetHistoricalData)).Methods("GET")
    router.HandleFunc("/api/admin/download-db", adminGuardMiddleware(adminDownloadDB)).Methods("GET")
    router.HandleFunc("/api/admin/model-usage-by-user", adminGuardMiddleware(adminModelUsageByUser)).Methods("GET")
    router.HandleFunc("/api/admin/usage-report", adminGuardMiddleware(adminUsageReport)).Methods("GET")
    router.HandleFunc("/api/admin/openai-costs", adminGuardMiddleware(adminOpenAICosts)).Methods("POST")
    router.HandleFunc("/api/admin/renewal-funnel", adminGuardMiddleware(adminRenewalFunnel)).Methods("GET")
    router.HandleFunc("/api/admin/renewal-stats", adminGuardMiddleware(adminRenewalStats)).Methods("GET")
    // D1 referral program stats for the Stellar Vault Referrals tab (see referral.go)
    router.HandleFunc("/api/admin/referral-stats", adminGuardMiddleware(adminReferralStats)).Methods("GET")
    // Monthly P&L: net store revenue vs token spend (Stellar Vault Finance tab, see finance.go)
    router.HandleFunc("/api/admin/finance-stats", adminGuardMiddleware(adminFinanceStats)).Methods("GET")
    router.HandleFunc("/api/admin/engagement-insights", adminGuardMiddleware(adminEngagementInsights)).Methods("GET")
    // Send a push notification to a device (by device_id) or user (by email).
    // Admin secret + 2FA code required, same gate as the other admin actions.
    router.HandleFunc("/api/admin/send-push", adminGuardMiddleware(adminSendPush)).Methods("POST")
    router.HandleFunc("/api/admin/send-email", adminGuardMiddleware(adminSendEmail)).Methods("POST")

    log.Println("✓ Registered routes:")
    log.Println("  [PUBLIC]    POST /api/user/register - Register device and get tokens")
    log.Println("  [PUBLIC]    POST /api/auth/refresh - Refresh access token")
    log.Println("  [PUBLIC]    POST /api/auth/request-code - Request email verification code")
    log.Println("  [PUBLIC]    POST /api/auth/verify-code - Verify code and get tokens")
    log.Println("  [PUBLIC]    POST /api/auth/verify-link - Verify e-mail sign-in link token and get tokens")
    log.Println("  [ANALYTICS] POST /api/analytics/event - Track single analytics event")
    log.Println("  [ANALYTICS] POST /api/analytics/events - Track batch analytics events")
    log.Println("  [BOT]       GET  /api/bot/check-email - Check if email exists (BOT_API_SECRET)")
    log.Println("  [BOT]       POST /api/bot/grant-subscription - Grant subscription from bot (BOT_API_SECRET)")
    log.Println("  [ADMIN]     POST /api/admin/request-code - Request admin verification code")
    log.Println("  [ADMIN]     POST /api/admin/grant-subscription - Grant subscription (2FA required)")
    log.Println("  [ADMIN]     GET  /api/admin/users - List users (admin only)")
    log.Println("  [ADMIN]     POST /api/admin/toggle-super - Toggle super tier (admin only)")
    log.Println("  [ADMIN]     GET  /api/admin/analytics - Get usage analytics with token stats (admin only)")
    log.Println("  [ADMIN]     GET  /api/admin/user-calls - Get user API call history (admin only)")
    log.Println("  [ADMIN]     POST /api/admin/analytics-cleanup - Run retention cleanup (admin only)")
    log.Println("  [ADMIN]     GET  /api/admin/historical-data - Get aggregated historical data (admin only)")
    log.Println("  [ADMIN]     GET  /api/admin/download-db - Download database backup (2FA required)")
    log.Println("  [ADMIN]     GET  /api/admin/usage-report - Detailed usage report by email & date (2FA required)")
    log.Println("  [ADMIN]     POST /api/admin/openai-costs - Proxy OpenAI Costs & Usage APIs (key not stored)")
    log.Println("  [ADMIN]     GET  /api/admin/finance-stats - Monthly net revenue vs token spend (admin only)")
    log.Println("  [PROTECTED] GET  /api/voice/status, POST /api/voice/ticket, POST /api/voice/usage - live voice call (Realtime client secret + metering)")
    log.Println("  [PROTECTED] POST /api/astrolog - Calculate chart (JWT required)")
    log.Println("  [MIXED]     POST /api/chart-facts - Natal chart facts (JWT, or astrolytix.com origin + IP limits)")
    log.Println("  [MIXED]     POST /api/radio/your-chart - «Your Chart» radio playlist (JWT, or astrolytix.com origin + IP limits)")
    log.Println("  [PUBLIC]    GET  /api/radio/cat/{sha1} - Radio catalog insert audio (keys from cat/index.json only)")
    log.Println("  [PROTECTED] POST /api/transit-year - Batch transit data for year (JWT required)")
    log.Println("  [PROTECTED] POST /api/chatgpt - ChatGPT proxy (JWT required)")
    log.Println("  [PROTECTED] GET  /api/user/info - Get user info (JWT required)")
    log.Println("  [PROTECTED] POST /api/user/purchases - Record purchase (JWT required)")
    log.Println("  [PROTECTED] GET  /api/user/purchases - Get purchase history (JWT required)")
    log.Println("  [PROTECTED] POST /api/invites/create - Create partner invite hash (JWT required)")
    log.Println("  [PUBLIC]    GET  /api/invites/{hash} - Resolve partner invite to birth data")
    log.Println("")
    log.Println("⚠️  JWT Authentication is ENABLED")
    log.Println("   Protected endpoints require 'Authorization: Bearer <token>' header")

    // CORS configuration
    c := cors.New(cors.Options{
        AllowedOrigins: []string{"*"}, // Configure this for your app
        AllowedMethods: []string{"GET", "POST"},
        AllowedHeaders: []string{"Content-Type", "Authorization"}, // Added Authorization header
    })

    handler := c.Handler(router)

    // Start server with HTTPS if configured
    if USE_HTTPS == "true" && TLS_CERT_FILE != "" && TLS_KEY_FILE != "" {
        log.Printf("🔒 Astrolog API server starting with HTTPS on port %s", PORT)
        log.Printf("   Certificate: %s", TLS_CERT_FILE)
        log.Printf("   Private Key: %s", TLS_KEY_FILE)
        serveGraceful(PORT, handler, TLS_CERT_FILE, TLS_KEY_FILE)   // A147: socket from systemd + drain on SIGTERM
    } else {
        log.Printf("⚠️  Astrolog API server starting with HTTP (insecure) on port %s", PORT)
        log.Printf("   Set USE_HTTPS=true, TLS_CERT_FILE, and TLS_KEY_FILE for secure HTTPS")
        serveGraceful(PORT, handler, "", "")   // A147: socket from systemd + drain on SIGTERM
    }
}