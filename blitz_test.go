package blitzcompat

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
	// Verify Set-Cookie values are NOT percent-double-encoded.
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
