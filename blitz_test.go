package blitzcompat

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

// Exact vector produced by Blitz.js 0.36 (`secure-password` 4) for "Parity-Test-Pass-1".
const blitzRealVector = "JGFyZ29uMmlkJHY9MTkkbT02NTUzNix0PTIscD0xJDlIVVdQaFhGNllIRU5aemFMOEdyUWckamRiM2hJMVQ4NllaRWRFMkEwOHc4dU16cDBSK3lLTFNBZG9keWRVTUI0TQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestVerifyBlitzRealPasswordVectorAndWireFormat(t *testing.T) {
	check, err := VerifyPassword(blitzRealVector, "Parity-Test-Pass-1")
	if err != nil {
		t.Fatalf("expected Blitz real vector to verify, got err: %v", err)
	}
	if check != PasswordValid {
		t.Fatalf("expected PasswordValid, got %q", check)
	}
	if _, err := VerifyPassword(blitzRealVector, "wrong-password"); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on wrong password, got %v", err)
	}
	if name := ErrorName(ErrAuthentication); name != "AuthenticationError" {
		t.Fatalf("ErrorName(ErrAuthentication) = %q", name)
	}

	// HashPassword emits exact 128-byte NUL-padded Base64 Argon2id PHC string.
	stored, err := HashPassword("another-pass-2026")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	if len(raw) != BlitzHashBytes {
		t.Fatalf("expected 128-byte NUL-padded buffer, got %d bytes", len(raw))
	}
	phc := strings.TrimRight(string(raw), "\x00")
	if !strings.HasPrefix(phc, "$argon2id$v=19$m=65536,t=2,p=1$") {
		t.Fatalf("unexpected PHC header: %q", phc)
	}
	check, err = VerifyPassword(stored, "another-pass-2026")
	if err != nil || check != PasswordValid {
		t.Fatalf("roundtrip check=%q err=%v", check, err)
	}
}

func TestLegacyPasswordFallbacksAndTransparentRehash(t *testing.T) {
	ctx := context.Background()
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)

	// 1. Weak argon2id (m=32768, t=1) -> PasswordValidNeedsRehash + callback invoked.
	weakKey := argon2.IDKey([]byte("weak-pass"), salt, 1, 32768, 1, 32)
	weakPHC := fmt.Sprintf("$argon2id$v=19$m=32768,t=1,p=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(weakKey))
	weakBuf := make([]byte, 128)
	copy(weakBuf, []byte(weakPHC))
	weakStored := base64.StdEncoding.EncodeToString(weakBuf)

	var upgradedHash string
	rehashed, err := VerifyAndRehash(ctx, weakStored, "weak-pass", func(_ context.Context, newHash string) error {
		upgradedHash = newHash
		return nil
	})
	if err != nil || !rehashed || upgradedHash == "" {
		t.Fatalf("VerifyAndRehash(weak) = (%v, %v), upgraded=%q", rehashed, err, upgradedHash)
	}
	if check, err := VerifyPassword(upgradedHash, "weak-pass"); err != nil || check != PasswordValid {
		t.Fatalf("upgraded hash must verify as PasswordValid: check=%q err=%v", check, err)
	}

	// Already strong Blitz hash does NOT rehash.
	called := false
	rehashed, err = VerifyAndRehash(ctx, upgradedHash, "weak-pass", func(_ context.Context, _ string) error {
		called = true
		return nil
	})
	if err != nil || rehashed || called {
		t.Fatalf("strong hash should not trigger rehash: rehashed=%v called=%v err=%v", rehashed, called, err)
	}

	// 2. Legacy argon2i -> valid-needs-rehash
	keyI := argon2.Key([]byte("argon2i-pass"), salt, 2, 65536, 1, 32)
	phcI := fmt.Sprintf("$argon2i$v=19$m=65536,t=2,p=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(keyI))
	bufI := make([]byte, 128)
	copy(bufI, []byte(phcI))
	if check, err := VerifyPassword(base64.StdEncoding.EncodeToString(bufI), "argon2i-pass"); err != nil || check != PasswordValidNeedsRehash {
		t.Fatalf("argon2i check=%q err=%v", check, err)
	}

	// 3. Raw unwrapped PHC -> valid-needs-rehash
	if check, err := VerifyPassword(phcI, "argon2i-pass"); err != nil || check != PasswordValidNeedsRehash {
		t.Fatalf("raw PHC check=%q err=%v", check, err)
	}

	// 4. BetterAuth scrypt -> valid-needs-rehash
	scryptSaltHex := hex.EncodeToString(salt)
	scryptKey, _ := scrypt.Key([]byte("scrypt-pass"), []byte(scryptSaltHex), 16384, 16, 1, 64)
	scryptStored := scryptSaltHex + ":" + hex.EncodeToString(scryptKey)
	if check, err := VerifyPassword(scryptStored, "scrypt-pass"); err != nil || check != PasswordValidNeedsRehash {
		t.Fatalf("BetterAuth scrypt check=%q err=%v", check, err)
	}

	// 5. Bcrypt -> valid-needs-rehash
	bc, _ := bcrypt.GenerateFromPassword([]byte("bcrypt-pass"), bcrypt.MinCost)
	if check, err := VerifyPassword(string(bc), "bcrypt-pass"); err != nil || check != PasswordValidNeedsRehash {
		t.Fatalf("bcrypt check=%q err=%v", check, err)
	}

	// 6. Rejects UUID / empty / garbage
	for _, bad := range []string{"0941c7a2-1111-4222-8333-444455556666", "", "not-a-hash"} {
		if _, err := VerifyPassword(bad, "x"); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("expected ErrAuthentication for %q, got %v", bad, err)
		}
	}
}

func TestCUIDv1FormatAndConcurrencyUniqueness(t *testing.T) {
	const workers = 16
	const perWorker = 100
	results := make(chan string, workers*perWorker)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				results <- GenerateCUID()
			}
		}()
	}
	wg.Wait()
	close(results)

	seen := make(map[string]struct{}, workers*perWorker)
	for id := range results {
		if !IsValidCUID(id) {
			t.Fatalf("generated CUID %q failed /^c[a-z0-9]{24}$/", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate CUID generated: %q", id)
		}
		seen[id] = struct{}{}
	}
	if IsValidCUID("x123456789012345678901234") || IsValidCUID("cUPPERCASE123456789012345") || IsValidCUID("cshort") {
		t.Fatalf("IsValidCUID accepted invalid IDs")
	}
}

func TestAnonymousJWTSecurity(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	tok, err := CreateAnonymousSessionToken(AnonymousPayload{
		AntiCSRFToken: "csrf-123",
		Handle:        GenerateAnonymousSessionHandle(),
		PublicData:    map[string]any{"userId": nil},
	}, secret)
	if err != nil {
		t.Fatalf("CreateAnonymousSessionToken failed: %v", err)
	}
	parsed, err := ParseAnonymousSessionToken(tok, secret)
	if err != nil || parsed == nil || parsed.AntiCSRFToken != "csrf-123" || !parsed.IsAnonymous {
		t.Fatalf("unexpected parsed JWT: %+v err=%v", parsed, err)
	}

	// Wrong secret rejected.
	if p, _ := ParseAnonymousSessionToken(tok, "wrong-secret-0123456789abcdef0123"); p != nil {
		t.Fatalf("wrong secret should be rejected")
	}

	// alg=none downgrade rejected.
	parts := strings.Split(tok, ".")
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	if p, _ := ParseAnonymousSessionToken(noneHdr+"."+parts[1]+".", secret); p != nil {
		t.Fatalf("alg=none JWT must be rejected")
	}
}

func TestBlitzSessionLifecycleRollingRenewalAndCSRF(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	store := NewMemorySessionStore()
	mgr := NewManager(store, SessionConfig{
		IsProd:               false,
		AllowDevSecret:       true,
		SessionExpiryMinutes: 100, // 100 minutes so quarter elapsed = 25m
		Clock:                func() time.Time { return now },
	})

	// 1. First GET creates anonymous JWT session + CSRF + public-data cookies.
	req := httptest.NewRequest(http.MethodGet, "http://localhost:3000/", nil)
	sess, eff, err := mgr.SessionForRequest(ctx, req)
	if err != nil {
		t.Fatalf("SessionForRequest GET failed: %v", err)
	}
	if sess.UserID() != "" || !strings.HasSuffix(sess.Handle(), ":ajwt") {
		t.Fatalf("expected anonymous :ajwt session, got uid=%q handle=%q", sess.UserID(), sess.Handle())
	}
	if len(strings.Split(eff.CookieValue(CookieAnonymous), ".")) != 3 {
		t.Fatalf("expected 3-part anonymous JWT cookie")
	}
	pubRaw, err := FromBase64(eff.CookieValue(CookiePublicData))
	if err != nil || pubRaw != `{"userId":null}` {
		t.Fatalf("unexpected publicData cookie: %q err=%v", pubRaw, err)
	}

	// 2. Login via Create -> opaque session stored as sha256(token).
	if err := sess.Create(ctx, map[string]any{"userId": "user-1", "role": "User"}, map[string]any{"plan": "pro"}); err != nil {
		t.Fatalf("sess.Create failed: %v", err)
	}
	token := eff.CookieValue(CookieSession)
	csrf := eff.CookieValue(CookieCSRF)
	parsed, err := ParseSessionToken(token)
	if err != nil || parsed.Version != "v0" || !strings.HasSuffix(parsed.Handle, ":ots") {
		t.Fatalf("unexpected parsed token: %+v err=%v", parsed, err)
	}
	stored, _ := store.Find(ctx, parsed.Handle)
	if stored == nil || stored.HashedSessionToken == nil || *stored.HashedSessionToken != Hash256(token) {
		t.Fatalf("expected DB hashedSessionToken == sha256(token)")
	}
	initialExp := *stored.ExpiresAt

	// 3. Authenticated POST with matching anti-csrf succeeds.
	postReq := httptest.NewRequest(http.MethodPost, "http://localhost:3000/api/action", nil)
	postReq.AddCookie(&http.Cookie{Name: CookieSession, Value: token})
	postReq.Header.Set(HeaderCSRF, csrf)
	authSess, _, err := mgr.SessionForRequest(ctx, postReq)
	if err != nil || authSess.UserID() != "user-1" {
		t.Fatalf("authenticated POST failed: uid=%q err=%v", authSess.UserID(), err)
	}

	// Private data readable.
	priv, err := authSess.GetPrivateData(ctx)
	if err != nil || priv["plan"] != "pro" {
		t.Fatalf("GetPrivateData = %v err=%v", priv, err)
	}

	// 4. Rolling renewal triggers after 25% of lifetime elapses (advance 30m of 100m).
	now = now.Add(30 * time.Minute)
	postReq2 := httptest.NewRequest(http.MethodPost, "http://localhost:3000/api/action", nil)
	postReq2.AddCookie(&http.Cookie{Name: CookieSession, Value: token})
	postReq2.Header.Set(HeaderCSRF, csrf)
	_, renewEff, err := mgr.SessionForRequest(ctx, postReq2)
	if err != nil {
		t.Fatalf("rolling renewal POST failed: %v", err)
	}
	if renewEff.CookieValue(CookieSession) != token {
		t.Fatalf("expected refreshed session cookie")
	}
	storedAfterRenew, _ := store.Find(ctx, parsed.Handle)
	if !storedAfterRenew.ExpiresAt.After(initialExp) {
		t.Fatalf("expected rolling session expiresAt extended: before=%s after=%s", initialExp, storedAfterRenew.ExpiresAt)
	}

	// 5. Wrong anti-CSRF fails with ErrCSRFTokenMismatch + csrf-error: true header.
	badPost := httptest.NewRequest(http.MethodPost, "http://localhost:3000/api/action", nil)
	badPost.AddCookie(&http.Cookie{Name: CookieSession, Value: token})
	badPost.Header.Set(HeaderCSRF, "wrong-csrf")
	_, badEff, err := mgr.SessionForRequest(ctx, badPost)
	if !errors.Is(err, ErrCSRFTokenMismatch) || badEff.HeaderValue(HeaderCSRFError) != "true" {
		t.Fatalf("expected CSRF failure + header, got err=%v hdr=%q", err, badEff.HeaderValue(HeaderCSRFError))
	}

	// 6. SetPublicData syncs role across all active sessions of the user.
	// Create a second session for user-1 first.
	sess2, _, _ := mgr.SessionForRequest(ctx, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
	_ = sess2.Create(ctx, map[string]any{"userId": "user-1", "role": "User"}, nil)
	if err := authSess.SetPublicData(ctx, map[string]any{"role": "Admin"}); err != nil {
		t.Fatalf("SetPublicData failed: %v", err)
	}
	s2Row, _ := store.Find(ctx, sess2.Handle())
	if s2Row == nil || s2Row.PublicData == nil || !strings.Contains(*s2Row.PublicData, `"Admin"`) {
		t.Fatalf("expected role synced to peer session, got %+v", s2Row)
	}

	// 7. Role authorization & RevokeAll.
	if err := authSess.Authorize("Admin"); err != nil {
		t.Fatalf("Authorize(Admin) failed: %v", err)
	}
	if err := authSess.Authorize("SuperAdmin"); !errors.Is(err, ErrAuthorization) {
		t.Fatalf("expected ErrAuthorization, got %v", err)
	}
	if err := authSess.RevokeAll(ctx); err != nil {
		t.Fatalf("RevokeAll failed: %v", err)
	}
	rem, _ := store.FindForUser(ctx, "user-1")
	if len(rem) != 0 {
		t.Fatalf("expected all sessions deleted after RevokeAll, found %d", len(rem))
	}

	// 8. Garbled cookie degrades gracefully to anonymous session.
	garbled := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	garbled.AddCookie(&http.Cookie{Name: CookieSession, Value: "not-valid"})
	gSess, _, err := mgr.SessionForRequest(ctx, garbled)
	if err != nil || gSess.UserID() != "" {
		t.Fatalf("garbled cookie should create anon session: uid=%q err=%v", gSess.UserID(), err)
	}
	var pub map[string]any
	_ = json.Unmarshal([]byte(gSess.kernel.PublicDataJSON), &pub)
	if pub["userId"] != nil {
		t.Fatalf("expected nil userId")
	}
}

func TestHTTPMiddlewareAndLaravelPackageIntegration(t *testing.T) {
	// 1. Standard net/http Middleware
	mgr := NewManager(NewMemorySessionStore(), SessionConfig{IsProd: false, AllowDevSecret: true})
	h := mgr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := SessionFromContext(r.Context())
		if sess == nil {
			t.Error("missing SessionContext")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodGet {
			_ = sess.Create(r.Context(), map[string]any{"userId": "u-http", "role": "User"}, nil)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sess.UserID()))
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/login", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "u-http" {
		t.Fatalf("GET /login = %d %q", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	var sessCookie, csrfCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == CookieSession {
			sessCookie = c
		}
		if c.Name == CookieCSRF {
			csrfCookie = c
		}
	}
	if sessCookie == nil || csrfCookie == nil {
		t.Fatalf("expected session & CSRF cookies, got %+v", cookies)
	}

	// Mutating request without CSRF header -> 403 CSRFTokenMismatchError
	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodPost, "http://localhost/mutate", nil)
	reqBad.AddCookie(sessCookie)
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden || recBad.Header().Get(HeaderCSRFError) != "true" {
		t.Fatalf("expected 403 CSRF error, got %d hdr=%q", recBad.Code, recBad.Header().Get(HeaderCSRFError))
	}

	// Mutating request with valid CSRF header -> 200
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodPost, "http://localhost/mutate", nil)
	reqOK.AddCookie(sessCookie)
	reqOK.Header.Set(HeaderCSRF, csrfCookie.Value)
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || recOK.Body.String() != "u-http" {
		t.Fatalf("expected 200 u-http, got %d %q", recOK.Code, recOK.Body.String())
	}

	// 2. Laravel for Go Package + WebMiddleware
	env := config.NewEnv(map[string]string{
		"APP_ENV":            "testing",
		"APP_KEY":            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":     "memory",
		"CACHE_STORE":        "memory",
		"SESSION_SECRET_KEY": "0123456789abcdef0123456789abcdef",
	})
	pkg := New()
	var resolvedMgr *Manager

	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/blitz-me", web.Handler(func(r *web.Request) *web.Response {
					resolvedMgr = ManagerFrom(r.Context())
					sess := SessionFromContext(r.Context())
					return web.Text(sess.Handle())
				}).Through(pkg.Manager().WebMiddleware()))
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New failed: %v", err)
	}
	defer func() { _ = app.Close() }()

	wRec := httptest.NewRecorder()
	app.ServeHTTP(wRec, httptest.NewRequest(http.MethodGet, "http://localhost/blitz-me", nil))
	if wRec.Code != http.StatusOK || !strings.HasSuffix(wRec.Body.String(), ":ajwt") {
		t.Fatalf("Laravel /blitz-me = %d %q", wRec.Code, wRec.Body.String())
	}
	if resolvedMgr == nil || resolvedMgr != pkg.Manager() {
		t.Fatalf("expected ManagerFrom(ctx) to match pkg.Manager()")
	}
	// Verify Set-Cookie values are NOT percent-double-encoded, including padded Base64 ('=').
	setCookies := wRec.Header().Values("Set-Cookie")
	foundAnon := false
	for _, sc := range setCookies {
		if strings.HasPrefix(sc, CookieAnonymous+"=") {
			foundAnon = true
			if strings.Contains(sc, "%3D") {
				t.Fatalf("Set-Cookie must not double-encode '=': %q", sc)
			}
		}
	}
	if !foundAnon {
		t.Fatalf("expected %s Set-Cookie header, got %v", CookieAnonymous, setCookies)
	}

	// Verify padded Base64 value ("YQ==") survives Laravel WebMiddleware pipeline unescaped.
	appPadded, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{New()},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/padded", web.Handler(func(r *web.Request) *web.Response {
					sess := SessionFromContext(r.Context())
					sess.Effects().SetCookie(CookiePublicData, "YQ==", time.Now().Add(time.Hour))
					return web.Text("ok")
				}).Through(pkg.Manager().WebMiddleware()))
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New(padded) failed: %v", err)
	}
	defer func() { _ = appPadded.Close() }()

	padRec := httptest.NewRecorder()
	appPadded.ServeHTTP(padRec, httptest.NewRequest(http.MethodGet, "http://localhost/padded", nil))
	foundPaddedRaw := false
	for _, sc := range padRec.Header().Values("Set-Cookie") {
		if strings.HasPrefix(sc, CookiePublicData+"=") {
			if strings.Contains(sc, "YQ%3D%3D") {
				t.Fatalf("padded Base64 cookie was percent-encoded: %q", sc)
			}
			if strings.Contains(sc, CookiePublicData+"=YQ==") {
				foundPaddedRaw = true
			}
		}
	}
	if !foundPaddedRaw {
		t.Fatalf("expected raw YQ== in Set-Cookie, got %v", padRec.Header().Values("Set-Cookie"))
	}
	foundPaddedParsed := false
	for _, c := range padRec.Result().Cookies() {
		if c.Name == CookiePublicData && c.Value == "YQ==" {
			foundPaddedParsed = true
		}
	}
	if !foundPaddedParsed {
		t.Fatalf("expected parsed cookie %s == YQ==", CookiePublicData)
	}
}

func TestDevSecretOptInAndSecureCookieNotBypassedByHostHeader(t *testing.T) {
	// H9: Empty SessionSecret with IsProd=false MUST fail closed unless AllowDevSecret=true.
	noOptIn := SessionConfig{IsProd: false}
	if sec, ok := noOptIn.EffectiveSessionSecret(); ok || sec != "" {
		t.Fatalf("expected fail-closed empty secret without AllowDevSecret, got (%q, %v)", sec, ok)
	}
	mgrFail := NewManager(NewMemorySessionStore(), noOptIn)
	if _, _, err := mgrFail.SessionForRequest(context.Background(), httptest.NewRequest(http.MethodGet, "http://localhost/", nil)); err == nil {
		t.Fatal("expected SessionForRequest to fail when SessionSecret is empty and AllowDevSecret is false")
	}

	// Explicit AllowDevSecret=true outside prod returns DefaultDevSessionSecret.
	optIn := SessionConfig{IsProd: false, AllowDevSecret: true}
	if sec, ok := optIn.EffectiveSessionSecret(); !ok || sec != DefaultDevSessionSecret {
		t.Fatalf("expected DefaultDevSessionSecret with AllowDevSecret=true, got (%q, %v)", sec, ok)
	}

	// In production, AllowDevSecret=true MUST NEVER bypass the >= 32-char secret requirement!
	prodOptIn := SessionConfig{IsProd: true, AllowDevSecret: true}
	if sec, ok := prodOptIn.EffectiveSessionSecret(); ok || sec != "" {
		t.Fatalf("prod must reject empty secret even if AllowDevSecret=true, got (%q, %v)", sec, ok)
	}
	prodShort := SessionConfig{IsProd: true, SessionSecret: "too-short", AllowDevSecret: true}
	if sec, ok := prodShort.EffectiveSessionSecret(); ok || sec != "" {
		t.Fatalf("prod must reject <32-char secret, got (%q, %v)", sec, ok)
	}

	// L5: Untrusted r.Host == "localhost" or "127.0.0.1" MUST NOT disable Secure flag in prod!
	prodCfg := SessionConfig{
		IsProd:        true,
		SessionSecret: "0123456789abcdef0123456789abcdef",
	}
	for _, spoofedHost := range []string{"localhost", "localhost:3000", "127.0.0.1", "127.0.0.1:8080"} {
		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		req.Host = spoofedHost
		eff := NewResponseEffects(req, prodCfg)
		eff.SetCookie(CookieSession, "tok", time.Now().Add(time.Hour))
		rec := httptest.NewRecorder()
		eff.ApplyTo(rec)
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 || !cookies[0].Secure {
			t.Fatalf("Host=%q must NOT disable Secure cookie in prod; cookies=%+v", spoofedHost, cookies)
		}
	}

	// Only explicit DisableSecureCookies=true config disables Secure in prod.
	prodInsecureCfg := prodCfg
	prodInsecureCfg.DisableSecureCookies = true
	effInsecure := NewResponseEffects(httptest.NewRequest(http.MethodGet, "https://example.com/", nil), prodInsecureCfg)
	effInsecure.SetCookie(CookieSession, "tok", time.Now().Add(time.Hour))
	recInsecure := httptest.NewRecorder()
	effInsecure.ApplyTo(recInsecure)
	if cookies := recInsecure.Result().Cookies(); len(cookies) != 1 || cookies[0].Secure {
		t.Fatalf("expected Secure=false when DisableSecureCookies=true, got %+v", cookies)
	}
}

type faultStore struct {
	base       SessionStore
	findErr    error
	createErr  error
	updateErr  error
	deleteErr  error
	createHits atomic.Int32
	updateHits atomic.Int32
}

func (f *faultStore) Create(ctx context.Context, s SessionWrite) error {
	f.createHits.Add(1)
	if f.createErr != nil {
		return f.createErr
	}
	return f.base.Create(ctx, s)
}

func (f *faultStore) Delete(ctx context.Context, handle string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	return f.base.Delete(ctx, handle)
}

func (f *faultStore) Find(ctx context.Context, handle string) (*StoredSession, error) {
	if f.findErr != nil {
		return nil, f.findErr
	}
	return f.base.Find(ctx, handle)
}

func (f *faultStore) FindForUser(ctx context.Context, userID string) ([]StoredSession, error) {
	return f.base.FindForUser(ctx, userID)
}

func (f *faultStore) Update(ctx context.Context, handle string, s SessionWrite) error {
	f.updateHits.Add(1)
	if f.updateErr != nil {
		return f.updateErr
	}
	return f.base.Update(ctx, handle, s)
}

type failingMarshaler struct{}

func (failingMarshaler) MarshalJSON() ([]byte, error) { return nil, errors.New("marshal boom") }

func TestSessionTransitionFaultsAndSerializationErrors(t *testing.T) {
	ctx := context.Background()
	sentinel := errors.New("db unavailable")

	// 1. Inject Find, Create, and Delete failures during anonymous -> authenticated transition.
	for _, mode := range []string{"find", "create", "delete"} {
		base := NewMemorySessionStore()
		fs := &faultStore{base: base}
		mgr := NewManager(fs, SessionConfig{IsProd: false, AllowDevSecret: true})

		sess, _, err := mgr.SessionForRequest(ctx, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
		if err != nil {
			t.Fatalf("%s: anon SessionForRequest: %v", mode, err)
		}
		if err := sess.SetPrivateData(ctx, map[string]any{"cart": "item-1"}); err != nil {
			t.Fatalf("%s: SetPrivateData: %v", mode, err)
		}
		anonHandle := sess.Handle()

		switch mode {
		case "find":
			fs.findErr = sentinel
		case "create":
			fs.createErr = sentinel
		case "delete":
			fs.deleteErr = sentinel
		}

		if err := sess.Create(ctx, map[string]any{"userId": "u1"}, map[string]any{"extra": "v"}); !errors.Is(err, sentinel) {
			t.Fatalf("%s: expected sentinel error, got %v", mode, err)
		}

		// Original anonymous private data must still exist in backing store.
		row, err := base.Find(ctx, anonHandle)
		if err != nil || row == nil || row.PrivateData == nil || !strings.Contains(*row.PrivateData, "item-1") {
			t.Fatalf("%s: anonymous private data was lost: row=%+v err=%v", mode, row, err)
		}
	}

	// 2. Serialization failures (NaN, cyclic map, failing MarshalJSON) return errors without corrupting data.
	store := NewMemorySessionStore()
	mgr := NewManager(store, SessionConfig{IsProd: false, AllowDevSecret: true})
	sess, _, err := mgr.SessionForRequest(ctx, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
	if err != nil {
		t.Fatalf("SessionForRequest: %v", err)
	}
	if err := sess.Create(ctx, map[string]any{"userId": "u1", "role": "User"}, map[string]any{"ok": "yes"}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	badValues := []any{math.NaN(), cyclic, failingMarshaler{}}

	for i, bad := range badValues {
		if err := sess.SetPublicData(ctx, map[string]any{"bad": bad}); err == nil {
			t.Fatalf("SetPublicData bad[%d]: expected error", i)
		}
		if err := sess.SetPrivateData(ctx, map[string]any{"bad": bad}); err == nil {
			t.Fatalf("SetPrivateData bad[%d]: expected error", i)
		}
		if err := sess.Create(ctx, map[string]any{"userId": "u1", "bad": bad}, nil); err == nil {
			t.Fatalf("Create bad pub[%d]: expected error", i)
		}
		if err := sess.Create(ctx, map[string]any{"userId": "u1"}, map[string]any{"bad": bad}); err == nil {
			t.Fatalf("Create bad priv[%d]: expected error", i)
		}
	}

	// Existing data must be completely intact.
	if sess.Role() != "User" || sess.UserID() != "u1" {
		t.Fatalf("public data corrupted after failed marshals: %+v", sess.PublicData())
	}
	priv, err := sess.GetPrivateData(ctx)
	if err != nil || priv["ok"] != "yes" {
		t.Fatalf("private data corrupted after failed marshals: %+v err=%v", priv, err)
	}
}

func TestConcurrentPrivateDataMergeAndLookupFailure(t *testing.T) {
	ctx := context.Background()

	// 1. Concurrent SetPrivateData updates on MemorySessionStore both survive.
	store := NewMemorySessionStore()
	mgr := NewManager(store, SessionConfig{IsProd: false, AllowDevSecret: true})
	sess, _, err := mgr.SessionForRequest(ctx, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
	if err != nil {
		t.Fatalf("SessionForRequest: %v", err)
	}
	if err := sess.Create(ctx, map[string]any{"userId": "u1"}, map[string]any{"init": "v0"}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		if err := sess.SetPrivateData(ctx, map[string]any{"fieldA": "A"}); err != nil {
			t.Errorf("SetPrivateData A: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		if err := sess.SetPrivateData(ctx, map[string]any{"fieldB": "B"}); err != nil {
			t.Errorf("SetPrivateData B: %v", err)
		}
	}()
	close(start)
	wg.Wait()

	priv, err := sess.GetPrivateData(ctx)
	if err != nil || priv["init"] != "v0" || priv["fieldA"] != "A" || priv["fieldB"] != "B" {
		t.Fatalf("concurrent SetPrivateData lost fields: %+v err=%v", priv, err)
	}

	// 2. Lookup failure on custom store must NOT fall through to Create or Update.
	sentinel := errors.New("find timeout")
	fs := &faultStore{base: NewMemorySessionStore(), findErr: sentinel}
	mgrCustom := NewManager(fs, SessionConfig{IsProd: false, AllowDevSecret: true})
	sc, _, err := mgrCustom.SessionForRequest(ctx, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
	if err != nil {
		t.Fatalf("SessionForRequest: %v", err)
	}
	if err := sc.SetPrivateData(ctx, map[string]any{"k": "v"}); !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel Find error, got %v", err)
	}
	if fs.createHits.Load() != 0 || fs.updateHits.Load() != 0 {
		t.Fatalf("expected 0 Create/Update calls after Find error, got create=%d update=%d", fs.createHits.Load(), fs.updateHits.Load())
	}
}

func TestPersistenceFailureRollbackAndRollingBoundary(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	base := NewMemorySessionStoreWithClock(func() time.Time { return now })
	fs := &faultStore{base: base}
	mgr := NewManager(fs, SessionConfig{
		IsProd:               false,
		AllowDevSecret:       true,
		SessionExpiryMinutes: 100, // 25m = exact quarter lifetime
		Clock:                func() time.Time { return now },
	})

	sess, eff, err := mgr.SessionForRequest(ctx, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
	if err != nil {
		t.Fatalf("SessionForRequest: %v", err)
	}
	if err := sess.Create(ctx, map[string]any{"userId": "u1", "role": "User"}, nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	token := eff.CookieValue(CookieSession)
	csrf := eff.CookieValue(CookieCSRF)

	// 1. SetPublicData failure leaves in-memory state and fresh effects untouched.
	postReq := httptest.NewRequest(http.MethodPost, "http://localhost/op", nil)
	postReq.AddCookie(&http.Cookie{Name: CookieSession, Value: token})
	postReq.Header.Set(HeaderCSRF, csrf)
	authSess, authEff, err := mgr.SessionForRequest(ctx, postReq)
	if err != nil {
		t.Fatalf("auth POST: %v", err)
	}
	sentinel := errors.New("update failed")
	fs.updateErr = sentinel
	if err := authSess.SetPublicData(ctx, map[string]any{"role": "Admin"}); !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error from SetPublicData, got %v", err)
	}
	if authSess.Role() != "User" {
		t.Fatalf("in-memory role mutated on failed SetPublicData: %q", authSess.Role())
	}
	if authEff.CookieValue(CookieSession) != "" || authEff.HeaderValue(HeaderPublicDataToken) != "" {
		t.Fatalf("replacement effects buffered despite Update failure")
	}

	// 2. Exact quarter-lifetime boundary: 25m - 1ns does not renew; exact 25m does renew (and propagates Update error!).
	fs.updateErr = nil
	now = now.Add(25*time.Minute - time.Nanosecond)
	reqBefore := httptest.NewRequest(http.MethodPost, "http://localhost/op", nil)
	reqBefore.AddCookie(&http.Cookie{Name: CookieSession, Value: token})
	reqBefore.Header.Set(HeaderCSRF, csrf)
	_, effBefore, err := mgr.SessionForRequest(ctx, reqBefore)
	if err != nil {
		t.Fatalf("before boundary: %v", err)
	}
	if effBefore.CookieValue(CookieSession) != "" {
		t.Fatalf("expected no renewal at 25m-1ns")
	}

	// At exact 25m: if Update fails, SessionForRequest returns the error and emits no cookies.
	now = now.Add(time.Nanosecond)
	fs.updateErr = sentinel
	reqExactFail := httptest.NewRequest(http.MethodPost, "http://localhost/op", nil)
	reqExactFail.AddCookie(&http.Cookie{Name: CookieSession, Value: token})
	reqExactFail.Header.Set(HeaderCSRF, csrf)
	_, effFail, err := mgr.SessionForRequest(ctx, reqExactFail)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected rolling renewal error at exact boundary, got %v", err)
	}
	if effFail.CookieValue(CookieSession) != "" {
		t.Fatalf("expected no session cookie on failed rolling renewal")
	}

	// At exact 25m with working store: renewal succeeds!
	fs.updateErr = nil
	reqExactOK := httptest.NewRequest(http.MethodPost, "http://localhost/op", nil)
	reqExactOK.AddCookie(&http.Cookie{Name: CookieSession, Value: token})
	reqExactOK.Header.Set(HeaderCSRF, csrf)
	_, effExact, err := mgr.SessionForRequest(ctx, reqExactOK)
	if err != nil || effExact.CookieValue(CookieSession) != token {
		t.Fatalf("expected rolling renewal at exact 25m boundary: err=%v cookie=%q", err, effExact.CookieValue(CookieSession))
	}
}

func TestMemoryStoreOwnershipExpiryContractsAndPGNilPool(t *testing.T) {
	ctx := context.Background()

	// 1. NewPGSessionStore(nil) fails cleanly.
	if s, err := NewPGSessionStore(nil); s != nil || err == nil {
		t.Fatalf("NewPGSessionStore(nil) = (%v, %v), want (nil, error)", s, err)
	}

	// 2. Pointer isolation, HasUserID contract, and ErrSessionNotFound.
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	store := NewMemorySessionStoreWithClock(func() time.Time { return now })

	uid := "u1"
	pub := `{"userId":"u1"}`
	exp := now.Add(10 * time.Minute)
	if err := store.Create(ctx, SessionWrite{
		Handle:     "h1",
		UserID:     &uid,
		HasUserID:  true,
		ExpiresAt:  &exp,
		PublicData: &pub,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Mutate caller variables after Create.
	uid = "mutated-uid"
	pub = "mutated-pub"
	exp = now.Add(-time.Hour)

	found, err := store.Find(ctx, "h1")
	if err != nil || found == nil || *found.UserID != "u1" || *found.PublicData != `{"userId":"u1"}` {
		t.Fatalf("caller pointer mutation leaked into store: %+v err=%v", found, err)
	}
	// Mutate returned Find pointer.
	*found.UserID = "hacked"
	*found.PublicData = "hacked"
	found2, _ := store.Find(ctx, "h1")
	if *found2.UserID != "u1" || *found2.PublicData != `{"userId":"u1"}` {
		t.Fatalf("Find pointer mutation leaked into store: %+v", found2)
	}
	// Mutate FindForUser results.
	list, _ := store.FindForUser(ctx, "u1")
	if len(list) != 1 {
		t.Fatalf("expected 1 row for u1, got %d", len(list))
	}
	*list[0].UserID = "hacked2"
	found3, _ := store.Find(ctx, "h1")
	if *found3.UserID != "u1" {
		t.Fatalf("FindForUser pointer mutation leaked into store: %+v", found3)
	}

	// Update HasUserID: omitted leaves UserID, explicit value sets it, explicit nil clears it.
	if err := store.Update(ctx, "h1", SessionWrite{}); err != nil {
		t.Fatalf("Update omitted UserID: %v", err)
	}
	if r, _ := store.Find(ctx, "h1"); *r.UserID != "u1" {
		t.Fatalf("omitted HasUserID changed UserID: %+v", r.UserID)
	}
	uid2 := "u2"
	if err := store.Update(ctx, "h1", SessionWrite{HasUserID: true, UserID: &uid2}); err != nil {
		t.Fatalf("Update new UserID: %v", err)
	}
	if r, _ := store.Find(ctx, "h1"); *r.UserID != "u2" {
		t.Fatalf("expected UserID=u2, got %+v", r.UserID)
	}
	if err := store.Update(ctx, "h1", SessionWrite{HasUserID: true, UserID: nil}); err != nil {
		t.Fatalf("Update nil UserID: %v", err)
	}
	if r, _ := store.Find(ctx, "h1"); r.UserID != nil {
		t.Fatalf("expected nil UserID, got %+v", r.UserID)
	}

	// Missing and deleted handles return ErrSessionNotFound.
	if err := store.Update(ctx, "unknown", SessionWrite{}); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("Update unknown err=%v, want ErrSessionNotFound", err)
	}
	_ = store.Delete(ctx, "h1")
	if err := store.Update(ctx, "h1", SessionWrite{}); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("Update deleted err=%v, want ErrSessionNotFound", err)
	}

	// 3. Expiry cleanup removes expired rows while preserving live rows.
	expShort := now.Add(5 * time.Minute)
	expLong := now.Add(60 * time.Minute)
	_ = store.Create(ctx, SessionWrite{Handle: "short1", ExpiresAt: &expShort})
	_ = store.Create(ctx, SessionWrite{Handle: "short2", ExpiresAt: &expShort})
	_ = store.Create(ctx, SessionWrite{Handle: "live1", ExpiresAt: &expLong})

	now = now.Add(10 * time.Minute)
	if pruned := store.PruneExpired(); pruned != 2 {
		t.Fatalf("PruneExpired = %d, want 2", pruned)
	}
	if r, _ := store.Find(ctx, "short1"); r != nil {
		t.Fatalf("expired short1 still present")
	}
	if r, _ := store.Find(ctx, "live1"); r == nil {
		t.Fatalf("live1 was erroneously pruned")
	}
}

func TestJSONMalformedLargeIntegersAndDeepPublicDataOwnership(t *testing.T) {
	ctx := context.Background()
	store := NewMemorySessionStore()
	mgr := NewManager(store, SessionConfig{IsProd: false, AllowDevSecret: true})

	// 1. Malformed persisted JSON returns error and is never silently overwritten.
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"truncated", `{"a":1`},
		{"array", `[1,2,3]`},
		{"null", `null`},
	} {
		raw := tc.raw
		_ = store.Create(ctx, SessionWrite{Handle: "bad-" + tc.name, PrivateData: &raw})
		sc := &SessionContext{
			store:   store,
			effects: NewResponseEffects(nil, SessionConfig{AllowDevSecret: true}),
			cfg:     SessionConfig{AllowDevSecret: true},
			names:   SessionConfig{}.cookieNames(),
			kernel:  sessionKernel{Handle: "bad-" + tc.name},
		}
		if _, err := sc.GetPrivateData(ctx); err == nil {
			t.Fatalf("%s: GetPrivateData expected error", tc.name)
		}
		if err := sc.SetPrivateData(ctx, map[string]any{"x": 1}); err == nil {
			t.Fatalf("%s: SetPrivateData expected error", tc.name)
		}
		row, _ := store.Find(ctx, "bad-"+tc.name)
		if row == nil || row.PrivateData == nil || *row.PrivateData != tc.raw {
			t.Fatalf("%s: malformed stored data was modified: %+v", tc.name, row)
		}
	}

	// 2. Large integer (9007199254740993) survives private-data merge without float64 rounding.
	bigRaw := `{"externalId":9007199254740993}`
	_ = store.Create(ctx, SessionWrite{Handle: "big-int", PrivateData: &bigRaw})
	scBig := &SessionContext{
		store:   store,
		effects: NewResponseEffects(nil, SessionConfig{AllowDevSecret: true}),
		cfg:     SessionConfig{AllowDevSecret: true},
		names:   SessionConfig{}.cookieNames(),
		kernel:  sessionKernel{Handle: "big-int"},
	}
	if err := scBig.SetPrivateData(ctx, map[string]any{"note": "ok"}); err != nil {
		t.Fatalf("SetPrivateData big-int: %v", err)
	}
	row, _ := store.Find(ctx, "big-int")
	if row == nil || row.PrivateData == nil || !strings.Contains(*row.PrivateData, "9007199254740993") {
		t.Fatalf("large integer corrupted: %v", row)
	}

	// 3. Deep PublicData ownership prevents external mutations from escaping.
	sess, _, err := mgr.SessionForRequest(ctx, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
	if err != nil {
		t.Fatalf("SessionForRequest: %v", err)
	}
	nested := map[string]any{"tier": "pro"}
	tags := []string{"alpha"}
	if err := sess.Create(ctx, map[string]any{"userId": "u1", "meta": nested, "tags": tags}, nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	nested["tier"] = "hacked"
	tags[0] = "hacked"
	pd := sess.PublicData()
	pd["meta"].(map[string]any)["tier"] = "hacked2"
	pd["tags"].([]any)[0] = "hacked2"

	fresh := sess.PublicData()
	if fresh["meta"].(map[string]any)["tier"] != "pro" || fresh["tags"].([]any)[0] != "alpha" {
		t.Fatalf("nested PublicData mutation escaped: %+v", fresh)
	}
	if !strings.Contains(sess.kernel.PublicDataJSON, `"pro"`) {
		t.Fatalf("PublicDataJSON mismatch: %s", sess.kernel.PublicDataJSON)
	}
}

type recording1xxWriter struct {
	header        http.Header
	informational []int
	finalStatus   int
	finalHeader   http.Header
}

func (w *recording1xxWriter) Header() http.Header { return w.header }
func (w *recording1xxWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		w.informational = append(w.informational, code)
		return
	}
	w.finalStatus = code
	w.finalHeader = w.header.Clone()
}
func (w *recording1xxWriter) Write(p []byte) (int, error) {
	if w.finalStatus == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return len(p), nil
}

func TestEffectsFlushInformationalHeadersRevokeMigrationAndErrorName(t *testing.T) {
	ctx := context.Background()

	// 1. ResponseEffects case-insensitive headers are deterministic across both adapters.
	eff := NewResponseEffects(nil, SessionConfig{AllowDevSecret: true})
	eff.SetHeader("X-Example", "one")
	if got := eff.HeaderValue("x-example"); got != "one" {
		t.Fatalf("HeaderValue case-insensitive = %q, want one", got)
	}
	eff.RemoveHeader("x-example")
	if got := eff.HeaderValue("X-Example"); got != "" {
		t.Fatalf("HeaderValue after case-insensitive remove = %q, want empty", got)
	}
	rec := httptest.NewRecorder()
	rec.Header().Set("X-Example", "preexisting")
	eff.ApplyTo(rec)
	if got := rec.Header().Get("X-Example"); got != "" {
		t.Fatalf("ApplyTo failed to remove header: %q", got)
	}
	webRes := web.Text("ok").WithHeader("X-Example", "preexisting")
	eff.ApplyToWebResponse(webRes)
	if got := webRes.Header.Get("X-Example"); got != "" {
		t.Fatalf("ApplyToWebResponse failed to remove header: %q", got)
	}

	// 2. EffectsResponseWriter flushes buffered effects before ResponseController.Flush().
	flushRec := httptest.NewRecorder()
	flushEff := NewResponseEffects(nil, SessionConfig{AllowDevSecret: true})
	flushEff.SetHeader("X-Stream", "yes")
	ew := &EffectsResponseWriter{ResponseWriter: flushRec, Effects: flushEff}
	if err := http.NewResponseController(ew).Flush(); err != nil {
		t.Fatalf("ResponseController.Flush failed: %v", err)
	}
	if !flushRec.Flushed || flushRec.Header().Get("X-Stream") != "yes" {
		t.Fatalf("effects not applied before Flush: flushed=%v hdr=%q", flushRec.Flushed, flushRec.Header().Get("X-Stream"))
	}

	// 3. Informational 103 Early Hints does not finalize effects.
	rw103 := &recording1xxWriter{header: make(http.Header)}
	eff103 := NewResponseEffects(nil, SessionConfig{AllowDevSecret: true})
	ew103 := &EffectsResponseWriter{ResponseWriter: rw103, Effects: eff103}
	ew103.WriteHeader(http.StatusEarlyHints)
	eff103.SetHeader("X-After-103", "applied")
	ew103.WriteHeader(http.StatusOK)
	if len(rw103.informational) != 1 || rw103.informational[0] != http.StatusEarlyHints || rw103.finalHeader.Get("X-After-103") != "applied" {
		t.Fatalf("103 finalized effects prematurely: info=%v final=%v", rw103.informational, rw103.finalHeader)
	}

	// 4. Revoke publishes HeaderSessionRevoked="true" and omits HeaderSessionCreated.
	mgr := NewManager(NewMemorySessionStore(), SessionConfig{IsProd: false, AllowDevSecret: true})
	sess, revEff, err := mgr.SessionForRequest(ctx, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
	if err != nil {
		t.Fatalf("SessionForRequest: %v", err)
	}
	if err := sess.Create(ctx, map[string]any{"userId": "u1"}, nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := sess.Revoke(ctx); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	revRec := httptest.NewRecorder()
	revEff.ApplyTo(revRec)
	if revRec.Header().Get(HeaderSessionRevoked) != "true" || revRec.Header().Get(HeaderSessionCreated) != "" {
		t.Fatalf("Revoke HTTP headers wrong: revoked=%q created=%q", revRec.Header().Get(HeaderSessionRevoked), revRec.Header().Get(HeaderSessionCreated))
	}
	revWeb := web.Text("ok")
	revEff.ApplyToWebResponse(revWeb)
	if revWeb.Header.Get(HeaderSessionRevoked) != "true" || revWeb.Header.Get(HeaderSessionCreated) != "" {
		t.Fatalf("Revoke web.Response headers wrong: revoked=%q created=%q", revWeb.Header.Get(HeaderSessionRevoked), revWeb.Header.Get(HeaderSessionCreated))
	}

	// 5. VerifyAndMigrate forces migration on already-current Blitz hash while VerifyAndRehashWith leaves it unchanged.
	var hashCalls, persistCalls int
	customHasher := func(pw string) (string, error) {
		hashCalls++
		return "migrated:" + pw, nil
	}
	var persisted string
	onPersist := func(_ context.Context, h string) error {
		persistCalls++
		persisted = h
		return nil
	}
	rehashed, err := VerifyAndRehashWith(ctx, blitzRealVector, "Parity-Test-Pass-1", customHasher, onPersist)
	if err != nil || rehashed || hashCalls != 0 || persistCalls != 0 {
		t.Fatalf("VerifyAndRehashWith should not force-migrate current hash: rehashed=%v err=%v calls=(%d,%d)", rehashed, err, hashCalls, persistCalls)
	}
	rehashed, err = VerifyAndMigrate(ctx, blitzRealVector, "Parity-Test-Pass-1", customHasher, onPersist)
	if err != nil || !rehashed || hashCalls != 1 || persistCalls != 1 || persisted != "migrated:Parity-Test-Pass-1" {
		t.Fatalf("VerifyAndMigrate failed: rehashed=%v err=%v calls=(%d,%d) persisted=%q", rehashed, err, hashCalls, persistCalls, persisted)
	}

	// 6. ErrorName handles typed nil *DomainError, nil error, and wrapped *DomainError without panicking.
	var typedNil *DomainError
	var errIface error = typedNil
	if got := ErrorName(errIface); got != "" {
		t.Fatalf("ErrorName(typedNil) = %q, want empty", got)
	}
	if got := ErrorName(nil); got != "" {
		t.Fatalf("ErrorName(nil) = %q, want empty", got)
	}
	if got := ErrorName(fmt.Errorf("wrapped: %w", ErrAuthorization)); got != "AuthorizationError" {
		t.Fatalf("ErrorName(wrapped) = %q, want AuthorizationError", got)
	}
}
