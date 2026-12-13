package blitzcompat

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.laravel.com/web"
)

const (
	// DefaultSessionTable matches Prisma's default Blitz.js `"Session"` table.
	DefaultSessionTable = "Session"
	// DefaultDevSessionSecret matches Blitz's development fallback secret.
	DefaultDevSessionSecret = "default-dev-secret"
)

var (
	validSessionTableRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

	// ErrSessionNotFound is returned by SessionStore.Update when the target
	// session handle does not exist (or has already expired in memory).
	ErrSessionNotFound = errors.New("blitzcompat: session not found")
)

// StoredSession represents a persisted Blitz session row.
type StoredSession struct {
	Handle             string
	UserID             *string
	ExpiresAt          *time.Time
	HashedSessionToken *string
	AntiCSRFToken      *string
	PublicData         *string
	PrivateData        *string
}

// SessionWrite holds fields written on Create or Update.
type SessionWrite struct {
	Handle             string
	UserID             *string
	HasUserID          bool
	ExpiresAt          *time.Time
	HashedSessionToken *string
	AntiCSRFToken      *string
	PublicData         *string
	PrivateData        *string
}

// SessionStore persists opaque authenticated sessions and anonymous private data.
type SessionStore interface {
	Create(ctx context.Context, s SessionWrite) error
	Delete(ctx context.Context, handle string) error
	Find(ctx context.Context, handle string) (*StoredSession, error)
	FindForUser(ctx context.Context, userID string) ([]StoredSession, error)
	Update(ctx context.Context, handle string, s SessionWrite) error
}

type privateDataMerger interface {
	MergePrivateData(ctx context.Context, handle string, patch map[string]any, expiresAt time.Time) error
}

type sessionTransitioner interface {
	TransitionAnonymousSession(ctx context.Context, anonHandle string, createWrite SessionWrite, privatePatch map[string]any) error
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneStoredSession(s StoredSession) StoredSession {
	s.UserID = clonePtr(s.UserID)
	s.ExpiresAt = clonePtr(s.ExpiresAt)
	s.HashedSessionToken = clonePtr(s.HashedSessionToken)
	s.AntiCSRFToken = clonePtr(s.AntiCSRFToken)
	s.PublicData = clonePtr(s.PublicData)
	s.PrivateData = clonePtr(s.PrivateData)
	return s
}

func cloneJSONValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return cloneJSONMap(typed)
	case []any:
		if typed == nil {
			return nil
		}
		out := make([]any, len(typed))
		for i, elem := range typed {
			out[i] = cloneJSONValue(elem)
		}
		return out
	case []string:
		if typed == nil {
			return nil
		}
		out := make([]string, len(typed))
		copy(out, typed)
		return out
	default:
		return v
	}
}

func cloneJSONMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneJSONValue(v)
	}
	return out
}

// MemorySessionStore is a race-safe in-memory SessionStore for unit tests and local dev.
type MemorySessionStore struct {
	mu        sync.RWMutex
	rows      map[string]StoredSession
	clock     func() time.Time
	lastSweep time.Time
}

// NewMemorySessionStore constructs an empty MemorySessionStore.
func NewMemorySessionStore() *MemorySessionStore {
	return NewMemorySessionStoreWithClock(nil)
}

// NewMemorySessionStoreWithClock constructs an empty MemorySessionStore using clock
// for expiration checks and opportunistic cleanup (defaults to time.Now().UTC()).
func NewMemorySessionStoreWithClock(clock func() time.Time) *MemorySessionStore {
	return &MemorySessionStore{
		rows:  make(map[string]StoredSession),
		clock: clock,
	}
}

func (m *MemorySessionStore) now() time.Time {
	m.mu.RLock()
	clk := m.clock
	m.mu.RUnlock()
	if clk != nil {
		return clk().UTC()
	}
	return time.Now().UTC()
}

func (m *MemorySessionStore) nowLocked() time.Time {
	if m.clock != nil {
		return m.clock().UTC()
	}
	return time.Now().UTC()
}

func (m *MemorySessionStore) setDefaultClock(clock func() time.Time) {
	if clock == nil {
		return
	}
	m.mu.Lock()
	if m.clock == nil {
		m.clock = clock
	}
	m.mu.Unlock()
}

func isRowExpired(row StoredSession, now time.Time) bool {
	return row.ExpiresAt != nil && row.ExpiresAt.Before(now)
}

func (m *MemorySessionStore) pruneExpiredLocked(now time.Time) int {
	removed := 0
	for h, row := range m.rows {
		if isRowExpired(row, now) {
			delete(m.rows, h)
			removed++
		}
	}
	m.lastSweep = now
	return removed
}

func (m *MemorySessionStore) maybeSweepLocked(now time.Time) {
	if m.lastSweep.IsZero() || now.Sub(m.lastSweep) >= time.Minute || len(m.rows) >= 1024 {
		m.pruneExpiredLocked(now)
	}
}

// PruneExpired physically removes all expired sessions from memory and returns
// the number of evicted rows.
func (m *MemorySessionStore) PruneExpired() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneExpiredLocked(m.nowLocked())
}

func (m *MemorySessionStore) Create(_ context.Context, s SessionWrite) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maybeSweepLocked(m.nowLocked())
	m.rows[s.Handle] = StoredSession{
		Handle:             s.Handle,
		UserID:             clonePtr(s.UserID),
		ExpiresAt:          clonePtr(s.ExpiresAt),
		HashedSessionToken: clonePtr(s.HashedSessionToken),
		AntiCSRFToken:      clonePtr(s.AntiCSRFToken),
		PublicData:         clonePtr(s.PublicData),
		PrivateData:        clonePtr(s.PrivateData),
	}
	return nil
}

func (m *MemorySessionStore) Delete(_ context.Context, handle string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rows, handle)
	return nil
}

func (m *MemorySessionStore) Find(_ context.Context, handle string) (*StoredSession, error) {
	m.mu.RLock()
	now := m.nowLocked()
	row, ok := m.rows[handle]
	m.mu.RUnlock()
	if !ok {
		return nil, nil
	}
	if isRowExpired(row, now) {
		m.mu.Lock()
		if cur, exists := m.rows[handle]; exists && isRowExpired(cur, m.nowLocked()) {
			delete(m.rows, handle)
		}
		m.mu.Unlock()
		return nil, nil
	}
	cp := cloneStoredSession(row)
	return &cp, nil
}

func (m *MemorySessionStore) FindForUser(_ context.Context, userID string) ([]StoredSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := m.nowLocked()
	var out []StoredSession
	for _, r := range m.rows {
		if isRowExpired(r, now) {
			continue
		}
		if r.UserID != nil && *r.UserID == userID {
			out = append(out, cloneStoredSession(r))
		}
	}
	return out, nil
}

func (m *MemorySessionStore) Update(_ context.Context, handle string, s SessionWrite) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowLocked()
	m.maybeSweepLocked(now)
	row, ok := m.rows[handle]
	if !ok || isRowExpired(row, now) {
		if ok {
			delete(m.rows, handle)
		}
		return ErrSessionNotFound
	}
	if s.HasUserID {
		row.UserID = clonePtr(s.UserID)
	}
	if s.ExpiresAt != nil {
		row.ExpiresAt = clonePtr(s.ExpiresAt)
	}
	if s.HashedSessionToken != nil {
		row.HashedSessionToken = clonePtr(s.HashedSessionToken)
	}
	if s.AntiCSRFToken != nil {
		row.AntiCSRFToken = clonePtr(s.AntiCSRFToken)
	}
	if s.PublicData != nil {
		row.PublicData = clonePtr(s.PublicData)
	}
	if s.PrivateData != nil {
		row.PrivateData = clonePtr(s.PrivateData)
	}
	m.rows[handle] = row
	return nil
}

// MergePrivateData atomically reads, merges, and persists privateData under the store lock.
func (m *MemorySessionStore) MergePrivateData(_ context.Context, handle string, patch map[string]any, expiresAt time.Time) error {
	if _, err := marshalPrivateData(patch); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowLocked()
	m.maybeSweepLocked(now)

	row, ok := m.rows[handle]
	if ok && isRowExpired(row, now) {
		delete(m.rows, handle)
		ok = false
	}

	var existing map[string]any
	if ok {
		var err error
		existing, err = decodeJSONObject(row.PrivateData)
		if err != nil {
			return err
		}
	} else {
		existing = map[string]any{}
	}
	for k, v := range patch {
		existing[k] = v
	}
	privJSON, err := marshalPrivateData(existing)
	if err != nil {
		return err
	}
	if ok {
		row.PrivateData = &privJSON
		m.rows[handle] = row
	} else {
		exp := expiresAt
		m.rows[handle] = StoredSession{
			Handle:      handle,
			ExpiresAt:   &exp,
			PrivateData: &privJSON,
		}
	}
	return nil
}

// TransitionAnonymousSession atomically migrates anonymous privateData into a new session
// and deletes the anonymous row inside a single critical section.
func (m *MemorySessionStore) TransitionAnonymousSession(_ context.Context, anonHandle string, createWrite SessionWrite, privatePatch map[string]any) error {
	if _, err := marshalPrivateData(privatePatch); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowLocked()
	m.maybeSweepLocked(now)

	mergedPriv := map[string]any{}
	anonFound := false
	if anonHandle != "" {
		if anon, ok := m.rows[anonHandle]; ok && !isRowExpired(anon, now) {
			anonFound = true
			existing, err := decodeJSONObject(anon.PrivateData)
			if err != nil {
				return err
			}
			for k, v := range existing {
				mergedPriv[k] = v
			}
		}
	}
	for k, v := range privatePatch {
		mergedPriv[k] = v
	}
	privJSON, err := marshalPrivateData(mergedPriv)
	if err != nil {
		return err
	}

	m.rows[createWrite.Handle] = StoredSession{
		Handle:             createWrite.Handle,
		UserID:             clonePtr(createWrite.UserID),
		ExpiresAt:          clonePtr(createWrite.ExpiresAt),
		HashedSessionToken: clonePtr(createWrite.HashedSessionToken),
		AntiCSRFToken:      clonePtr(createWrite.AntiCSRFToken),
		PublicData:         clonePtr(createWrite.PublicData),
		PrivateData:        &privJSON,
	}
	if anonFound {
		delete(m.rows, anonHandle)
	}
	return nil
}

// PGSessionStore persists Blitz sessions in a PostgreSQL table matching
// Blitz.js / Prisma's `"Session"` schema.
type PGSessionStore struct {
	pool   *pgxpool.Pool
	table  string
	quoted string
}

// NewPGSessionStore creates a PGSessionStore targeting `"Session"` (or custom
// tableName if provided).
func NewPGSessionStore(pool *pgxpool.Pool, tableName ...string) (*PGSessionStore, error) {
	if pool == nil {
		return nil, errors.New("blitzcompat: PostgreSQL pool is required")
	}
	tbl := DefaultSessionTable
	if len(tableName) > 0 && strings.TrimSpace(tableName[0]) != "" {
		tbl = strings.TrimSpace(tableName[0])
	}
	if !validSessionTableRe.MatchString(tbl) {
		return nil, fmt.Errorf("blitzcompat: invalid session table name %q", tbl)
	}
	return &PGSessionStore{
		pool:   pool,
		table:  tbl,
		quoted: `"` + tbl + `"`,
	}, nil
}

// TableName returns the PostgreSQL table name used by this store.
func (p *PGSessionStore) TableName() string { return p.table }

func (p *PGSessionStore) Create(ctx context.Context, s SessionWrite) error {
	query := fmt.Sprintf(`
		INSERT INTO %s ("createdAt", "updatedAt", "expiresAt", "handle", "hashedSessionToken", "antiCSRFToken", "publicData", "privateData", "userId")
		VALUES (NOW(), NOW(), $1, $2, $3, $4, $5, $6, $7)
	`, p.quoted)
	_, err := p.pool.Exec(ctx, query, s.ExpiresAt, s.Handle, s.HashedSessionToken, s.AntiCSRFToken, s.PublicData, s.PrivateData, s.UserID)
	return err
}

func (p *PGSessionStore) Delete(ctx context.Context, handle string) error {
	query := fmt.Sprintf(`DELETE FROM %s WHERE "handle" = $1`, p.quoted)
	_, err := p.pool.Exec(ctx, query, handle)
	return err
}

func (p *PGSessionStore) Find(ctx context.Context, handle string) (*StoredSession, error) {
	query := fmt.Sprintf(`
		SELECT "handle", "userId", "expiresAt", "hashedSessionToken", "antiCSRFToken", "publicData", "privateData"
		FROM %s WHERE "handle" = $1 LIMIT 1
	`, p.quoted)
	var row StoredSession
	err := p.pool.QueryRow(ctx, query, handle).Scan(
		&row.Handle, &row.UserID, &row.ExpiresAt, &row.HashedSessionToken,
		&row.AntiCSRFToken, &row.PublicData, &row.PrivateData,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

func (p *PGSessionStore) FindForUser(ctx context.Context, userID string) ([]StoredSession, error) {
	query := fmt.Sprintf(`
		SELECT "handle", "userId", "expiresAt", "hashedSessionToken", "antiCSRFToken", "publicData", "privateData"
		FROM %s WHERE "userId" = $1
	`, p.quoted)
	rows, err := p.pool.Query(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []StoredSession
	for rows.Next() {
		var row StoredSession
		if err := rows.Scan(
			&row.Handle, &row.UserID, &row.ExpiresAt, &row.HashedSessionToken,
			&row.AntiCSRFToken, &row.PublicData, &row.PrivateData,
		); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (p *PGSessionStore) Update(ctx context.Context, handle string, s SessionWrite) error {
	query := fmt.Sprintf(`
		UPDATE %s
		SET "updatedAt" = NOW(),
		    "expiresAt" = COALESCE($2, "expiresAt"),
		    "hashedSessionToken" = COALESCE($3, "hashedSessionToken"),
		    "antiCSRFToken" = COALESCE($4, "antiCSRFToken"),
		    "publicData" = COALESCE($5, "publicData"),
		    "privateData" = COALESCE($6, "privateData"),
		    "userId" = CASE WHEN $7 THEN $8 ELSE "userId" END
		WHERE "handle" = $1
	`, p.quoted)
	tag, err := p.pool.Exec(ctx, query, handle, s.ExpiresAt, s.HashedSessionToken, s.AntiCSRFToken, s.PublicData, s.PrivateData, s.HasUserID, s.UserID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrSessionNotFound
	}
	return nil
}

// MergePrivateData atomically reads, merges, and persists privateData inside a PostgreSQL transaction.
func (p *PGSessionStore) MergePrivateData(ctx context.Context, handle string, patch map[string]any, expiresAt time.Time) error {
	patchJSON, err := marshalPrivateData(patch)
	if err != nil {
		return err
	}
	selectQuery := fmt.Sprintf(`SELECT "privateData" FROM %s WHERE "handle" = $1 FOR UPDATE`, p.quoted)
	insertQuery := fmt.Sprintf(`
		INSERT INTO %s ("createdAt", "updatedAt", "expiresAt", "handle", "privateData")
		VALUES (NOW(), NOW(), $1, $2, $3)
		ON CONFLICT ("handle") DO NOTHING
	`, p.quoted)
	updateQuery := fmt.Sprintf(`UPDATE %s SET "updatedAt" = NOW(), "privateData" = $2 WHERE "handle" = $1`, p.quoted)

	for attempt := 0; attempt < 2; attempt++ {
		tx, err := p.pool.Begin(ctx)
		if err != nil {
			return err
		}
		var rawPriv *string
		err = tx.QueryRow(ctx, selectQuery, handle).Scan(&rawPriv)
		if errors.Is(err, pgx.ErrNoRows) {
			tag, insErr := tx.Exec(ctx, insertQuery, expiresAt, handle, patchJSON)
			if insErr != nil {
				_ = tx.Rollback(ctx)
				return insErr
			}
			if tag.RowsAffected() == 0 {
				_ = tx.Rollback(ctx)
				continue
			}
			return tx.Commit(ctx)
		}
		if err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		existing, err := decodeJSONObject(rawPriv)
		if err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		for k, v := range patch {
			existing[k] = v
		}
		mergedJSON, err := marshalPrivateData(existing)
		if err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if _, err := tx.Exec(ctx, updateQuery, handle, mergedJSON); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		return tx.Commit(ctx)
	}
	return errors.New("blitzcompat: concurrent private data merge failed after retry")
}

// TransitionAnonymousSession atomically migrates anonymous privateData into a new session
// and deletes the anonymous row inside a single PostgreSQL transaction.
func (p *PGSessionStore) TransitionAnonymousSession(ctx context.Context, anonHandle string, createWrite SessionWrite, privatePatch map[string]any) error {
	if _, err := marshalPrivateData(privatePatch); err != nil {
		return err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	mergedPriv := map[string]any{}
	anonFound := false
	if anonHandle != "" {
		selectQuery := fmt.Sprintf(`SELECT "privateData" FROM %s WHERE "handle" = $1 FOR UPDATE`, p.quoted)
		var rawPriv *string
		err := tx.QueryRow(ctx, selectQuery, anonHandle).Scan(&rawPriv)
		if err == nil {
			anonFound = true
			existing, decErr := decodeJSONObject(rawPriv)
			if decErr != nil {
				return decErr
			}
			for k, v := range existing {
				mergedPriv[k] = v
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	for k, v := range privatePatch {
		mergedPriv[k] = v
	}
	privJSON, err := marshalPrivateData(mergedPriv)
	if err != nil {
		return err
	}

	insertQuery := fmt.Sprintf(`
		INSERT INTO %s ("createdAt", "updatedAt", "expiresAt", "handle", "hashedSessionToken", "antiCSRFToken", "publicData", "privateData", "userId")
		VALUES (NOW(), NOW(), $1, $2, $3, $4, $5, $6, $7)
	`, p.quoted)
	if _, err := tx.Exec(ctx, insertQuery,
		createWrite.ExpiresAt, createWrite.Handle, createWrite.HashedSessionToken,
		createWrite.AntiCSRFToken, createWrite.PublicData, &privJSON, createWrite.UserID,
	); err != nil {
		return err
	}
	if anonFound {
		deleteQuery := fmt.Sprintf(`DELETE FROM %s WHERE "handle" = $1`, p.quoted)
		if _, err := tx.Exec(ctx, deleteQuery, anonHandle); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// SessionConfig configures Blitz cookie names, JWT signing, CSRF checks, and
// rolling expiry behavior.
type SessionConfig struct {
	// SessionSecret signs anonymous HS256 JWT cookies. Must be >= 32 chars when IsProd is true.
	// Outside production, SessionSecret must still be non-empty unless AllowDevSecret is true.
	SessionSecret string
	// IsProd enables production security defaults (min 32-char secret, Secure cookies).
	IsProd bool
	// AllowDevSecret explicitly opts in to falling back to DefaultDevSessionSecret when
	// IsProd is false and SessionSecret is empty (default false — fails closed).
	AllowDevSecret bool
	// DisableCSRF disables anti-CSRF header validation on non-GET/HEAD/OPTIONS requests.
	DisableCSRF bool
	// DisableSecureCookies forces Secure=false even in production (e.g. local HTTP dev/CI).
	DisableSecureCookies bool
	// CookiePrefix overrides DefaultCookiePrefix ("blitz").
	CookiePrefix string
	// CookieDomain optionally sets the Domain attribute on session cookies.
	CookieDomain string
	// SameSiteProd overrides SameSite in production (defaults to http.SameSiteNoneMode
	// for embedded webview compatibility; set to http.SameSiteLaxMode for web-only apps).
	SameSiteProd http.SameSite
	// SessionExpiryMinutes overrides SessionExpiryMinutes (default 30 days = 43200 min).
	SessionExpiryMinutes int
	// AnonymousSessionYears overrides AnonymousSessionYears (default 30 years).
	AnonymousSessionYears int
	// Clock overrides time.Now for deterministic rolling-session tests.
	Clock func() time.Time
}

// CookieNames returns the resolved Blitz session cookie names for cfg.CookiePrefix.
type CookieNames struct {
	Session    string
	Anonymous  string
	CSRF       string
	PublicData string
}

func (c SessionConfig) cookieNames() CookieNames {
	prefix := strings.TrimSpace(c.CookiePrefix)
	if prefix == "" {
		prefix = DefaultCookiePrefix
	}
	return CookieNames{
		Session:    prefix + "_sSessionToken",
		Anonymous:  prefix + "_sAnonymousSessionToken",
		CSRF:       prefix + "_sAntiCsrfToken",
		PublicData: prefix + "_sPublicDataToken",
	}
}

func (c SessionConfig) expiryMinutes() int {
	if c.SessionExpiryMinutes > 0 {
		return c.SessionExpiryMinutes
	}
	return SessionExpiryMinutes
}

func (c SessionConfig) anonYears() int {
	if c.AnonymousSessionYears > 0 {
		return c.AnonymousSessionYears
	}
	return AnonymousSessionYears
}

func (c SessionConfig) now() time.Time {
	if c.Clock != nil {
		return c.Clock().UTC()
	}
	return time.Now().UTC()
}

// EffectiveSessionSecret enforces >= 32 characters in production, and outside
// production requires SessionSecret to be set unless AllowDevSecret is explicitly true.
func (c SessionConfig) EffectiveSessionSecret() (string, bool) {
	if !c.IsProd {
		if strings.TrimSpace(c.SessionSecret) != "" {
			return c.SessionSecret, true
		}
		if c.AllowDevSecret {
			return DefaultDevSessionSecret, true
		}
		return "", false
	}
	if len(c.SessionSecret) < 32 {
		return "", false
	}
	return c.SessionSecret, true
}

// AllSessionCookieNames returns the standard Blitz cookie names (including legacy
// refresh and typo variants) cleared on hard session reset.
func AllSessionCookieNames(prefix ...string) []string {
	p := DefaultCookiePrefix
	if len(prefix) > 0 && strings.TrimSpace(prefix[0]) != "" {
		p = strings.TrimSpace(prefix[0])
	}
	return []string{
		p + "_sSessionToken",
		p + "_sAnonymousSessionToken",
		p + "_sIdRefreshToken",
		p + "_sAntiCsrfToken",
		p + "_sAntiCrfToken",
		p + "_sPublicDataToken",
	}
}

// ResponseEffects buffers cookie and header mutations from Blitz session
// operations and flushes them onto an http.ResponseWriter or web.Response.
type ResponseEffects struct {
	mu       sync.Mutex
	cookies  map[string]*http.Cookie
	headers  map[string]*string // nil value removes header
	names    CookieNames
	domain   string
	secure   bool
	sameSite http.SameSite
}

// NewResponseEffects creates a ResponseEffects buffer configured for cfg.
// Cookie Secure attributes are derived strictly from trusted SessionConfig flags
// (IsProd && !DisableSecureCookies), never from untrusted request Host headers.
func NewResponseEffects(_ *http.Request, cfg SessionConfig) *ResponseEffects {
	secure := cfg.IsProd && !cfg.DisableSecureCookies
	ss := http.SameSiteLaxMode
	if cfg.IsProd {
		if cfg.SameSiteProd != 0 {
			ss = cfg.SameSiteProd
		} else {
			ss = http.SameSiteNoneMode
		}
	}
	return &ResponseEffects{
		cookies:  make(map[string]*http.Cookie),
		headers:  make(map[string]*string),
		names:    cfg.cookieNames(),
		domain:   cfg.CookieDomain,
		secure:   secure,
		sameSite: ss,
	}
}

func (e *ResponseEffects) SetCookie(name, value string, expires time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	httpOnly := name == e.names.Session || name == e.names.Anonymous
	e.cookies[name] = &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Domain:   e.domain,
		Expires:  expires,
		HttpOnly: httpOnly,
		Secure:   e.secure,
		SameSite: e.sameSite,
	}
}

func (e *ResponseEffects) ClearCookie(name string) {
	e.SetCookie(name, "", time.Unix(0, 0).UTC())
}

func (e *ResponseEffects) SetHeader(name, value string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v := value
	e.headers[http.CanonicalHeaderKey(name)] = &v
}

func (e *ResponseEffects) RemoveHeader(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.headers[http.CanonicalHeaderKey(name)] = nil
}

// ApplyTo flushes all collected Set-Cookie and response headers onto w.
func (e *ResponseEffects) ApplyTo(w http.ResponseWriter) {
	if e == nil || w == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.cookies {
		http.SetCookie(w, c)
	}
	for k, v := range e.headers {
		if v == nil {
			w.Header().Del(k)
		} else {
			w.Header().Set(k, *v)
		}
	}
}

// ApplyToWebResponse flushes all collected headers and raw Set-Cookie headers
// onto a go.laravel.com/web.Response without double-encoding cookie values.
func (e *ResponseEffects) ApplyToWebResponse(res *web.Response) {
	if e == nil || res == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if res.Header == nil {
		res.Header = make(http.Header)
	}
	for _, c := range e.cookies {
		if raw := c.String(); raw != "" {
			res.Header.Add("Set-Cookie", raw)
		}
	}
	for k, v := range e.headers {
		if v == nil {
			res.Header.Del(k)
		} else {
			res.Header.Set(k, *v)
		}
	}
}

// CookieValue returns the latest buffered value for cookie name.
func (e *ResponseEffects) CookieValue(name string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if c, ok := e.cookies[name]; ok {
		return c.Value
	}
	return ""
}

// HeaderValue returns the latest buffered value for header name.
func (e *ResponseEffects) HeaderValue(name string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if v, ok := e.headers[http.CanonicalHeaderKey(name)]; ok && v != nil {
		return *v
	}
	return ""
}

// EffectsResponseWriter wraps http.ResponseWriter to apply ResponseEffects right
// before final status/body bytes are written or flushed.
type EffectsResponseWriter struct {
	http.ResponseWriter
	Effects *ResponseEffects
	wrote   bool
}

func (w *EffectsResponseWriter) applyEffects() {
	if !w.wrote {
		w.wrote = true
		w.Effects.ApplyTo(w.ResponseWriter)
	}
}

func (w *EffectsResponseWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.applyEffects()
	w.ResponseWriter.WriteHeader(code)
}

func (w *EffectsResponseWriter) Write(p []byte) (int, error) {
	w.applyEffects()
	return w.ResponseWriter.Write(p)
}

func (w *EffectsResponseWriter) FlushError() error {
	w.applyEffects()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *EffectsResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

type sessionKernel struct {
	Handle                string
	PublicData            map[string]any
	PublicDataJSON        string
	SessionToken          string
	AnonymousSessionToken string
	AntiCSRFToken         string
	JWTPayload            *AnonymousPayload
}

// SessionContext mirrors Blitz's `ctx.session`, bound to a single HTTP request.
type SessionContext struct {
	store   SessionStore
	effects *ResponseEffects
	cfg     SessionConfig
	names   CookieNames
	req     *http.Request
	kernel  sessionKernel
}

func (s *SessionContext) UserID() string {
	if s == nil || s.kernel.PublicData == nil {
		return ""
	}
	v, _ := s.kernel.PublicData["userId"].(string)
	return v
}

func (s *SessionContext) Handle() string {
	if s == nil {
		return ""
	}
	return s.kernel.Handle
}

func (s *SessionContext) PublicData() map[string]any {
	if s == nil || s.kernel.PublicData == nil {
		return map[string]any{"userId": nil}
	}
	return cloneJSONMap(s.kernel.PublicData)
}

func (s *SessionContext) AntiCSRFToken() string {
	if s == nil {
		return ""
	}
	return s.kernel.AntiCSRFToken
}

func (s *SessionContext) ImpersonatingFromUserID() string {
	if s == nil || s.kernel.PublicData == nil {
		return ""
	}
	v, _ := s.kernel.PublicData["impersonatingFromUserId"].(string)
	return v
}

func (s *SessionContext) Role() string {
	if s == nil || s.kernel.PublicData == nil {
		return ""
	}
	v, _ := s.kernel.PublicData["role"].(string)
	return v
}

func (s *SessionContext) Effects() *ResponseEffects {
	if s == nil {
		return nil
	}
	return s.effects
}

func (s *SessionContext) rolesHeld() []string {
	if s == nil || s.kernel.PublicData == nil {
		return nil
	}
	if raw, ok := s.kernel.PublicData["roles"]; ok && raw != nil {
		switch typed := raw.(type) {
		case []string:
			return typed
		case []any:
			out := make([]string, 0, len(typed))
			for _, item := range typed {
				if str, ok := item.(string); ok {
					out = append(out, str)
				}
			}
			return out
		}
	}
	if role, ok := s.kernel.PublicData["role"].(string); ok && role != "" {
		return []string{role}
	}
	return nil
}

// IsAuthorized returns true if the session is authenticated and holds at least
// one of the required roles (or any authenticated user when roles is empty).
func (s *SessionContext) IsAuthorized(roles ...string) bool {
	if s.UserID() == "" {
		return false
	}
	if len(roles) == 0 {
		return true
	}
	held := s.rolesHeld()
	for _, req := range roles {
		for _, h := range held {
			if h == req {
				return true
			}
		}
	}
	return false
}

// Authorize returns ErrAuthentication if unauthenticated or ErrAuthorization if
// none of the required roles match.
func (s *SessionContext) Authorize(roles ...string) error {
	if s.UserID() == "" {
		return ErrAuthentication
	}
	if !s.IsAuthorized(roles...) {
		return ErrAuthorization
	}
	return nil
}

// decodeJSONObject parses a stored JSON object using json.Number to preserve large integers
// and returns an error for malformed JSON, JSON null, non-object values, or trailing tokens.
func decodeJSONObject(raw *string) (map[string]any, error) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(*raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("blitzcompat: decode stored data: %w", err)
	}
	if obj == nil {
		return nil, errors.New("blitzcompat: expected stored JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("blitzcompat: unexpected trailing data in stored JSON object")
	}
	return obj, nil
}

func marshalPublicData(m map[string]any) (string, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("blitzcompat: marshal public data: %w", err)
	}
	return string(b), nil
}

func marshalPrivateData(m map[string]any) (string, error) {
	if m == nil {
		m = map[string]any{}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("blitzcompat: marshal private data: %w", err)
	}
	return string(b), nil
}

// normalizePublicData validates JSON serialization and returns an independent deep-cloned
// map (preserving exact numbers as json.Number) paired with its canonical JSON encoding.
func normalizePublicData(m map[string]any) (map[string]any, string, error) {
	pubJSON, err := marshalPublicData(m)
	if err != nil {
		return nil, "", err
	}
	cloned, err := decodeJSONObject(&pubJSON)
	if err != nil {
		return nil, "", err
	}
	return cloned, pubJSON, nil
}

// Create transitions to an authenticated opaque session (Blitz `session.$create`).
func (s *SessionContext) Create(ctx context.Context, publicData map[string]any, privateData map[string]any) error {
	mergedPub := make(map[string]any)
	if s.kernel.JWTPayload != nil {
		for k, v := range s.kernel.JWTPayload.PublicData {
			mergedPub[k] = v
		}
	}
	for k, v := range publicData {
		mergedPub[k] = v
	}
	userID, _ := mergedPub["userId"].(string)
	if userID == "" {
		return errors.New("blitzcompat: session.Create requires userId")
	}

	ownedPub, pubJSON, err := normalizePublicData(mergedPub)
	if err != nil {
		return err
	}
	if _, err := marshalPrivateData(privateData); err != nil {
		return err
	}

	csrf := CreateAntiCsrfToken()
	expiresAt := s.cfg.now().Add(time.Duration(s.cfg.expiryMinutes()) * time.Minute)
	handle := GenerateEssentialSessionHandle()
	token := CreateSessionToken(handle, pubJSON)
	hashedToken := Hash256(token)

	write := SessionWrite{
		Handle:             handle,
		UserID:             &userID,
		HasUserID:          true,
		ExpiresAt:          &expiresAt,
		HashedSessionToken: &hashedToken,
		AntiCSRFToken:      &csrf,
		PublicData:         &pubJSON,
	}

	anonHandle := ""
	if s.kernel.JWTPayload != nil && s.kernel.JWTPayload.IsAnonymous {
		anonHandle = s.kernel.JWTPayload.Handle
	}

	if anonHandle != "" {
		if tr, ok := s.store.(sessionTransitioner); ok {
			if err := tr.TransitionAnonymousSession(ctx, anonHandle, write, privateData); err != nil {
				return err
			}
		} else {
			anon, err := s.store.Find(ctx, anonHandle)
			if err != nil {
				return fmt.Errorf("blitzcompat: find anonymous private data: %w", err)
			}
			mergedPriv := make(map[string]any)
			if anon != nil {
				existing, err := decodeJSONObject(anon.PrivateData)
				if err != nil {
					return err
				}
				for k, v := range existing {
					mergedPriv[k] = v
				}
			}
			for k, v := range privateData {
				mergedPriv[k] = v
			}
			privJSON, err := marshalPrivateData(mergedPriv)
			if err != nil {
				return err
			}
			write.PrivateData = &privJSON
			if err := s.store.Create(ctx, write); err != nil {
				return err
			}
			if anon != nil {
				if err := s.store.Delete(ctx, anonHandle); err != nil {
					_ = s.store.Delete(ctx, handle)
					return fmt.Errorf("blitzcompat: delete anonymous private data: %w", err)
				}
			}
		}
	} else {
		privJSON, err := marshalPrivateData(privateData)
		if err != nil {
			return err
		}
		write.PrivateData = &privJSON
		if err := s.store.Create(ctx, write); err != nil {
			return err
		}
	}

	s.effects.SetCookie(s.names.Session, token, expiresAt)
	s.effects.SetCookie(s.names.CSRF, csrf, expiresAt)
	s.setPublicDataCookie(pubJSON, expiresAt)
	s.effects.ClearCookie(s.names.Anonymous)
	s.markCreated()

	s.kernel = sessionKernel{
		Handle:         handle,
		PublicData:     ownedPub,
		PublicDataJSON: pubJSON,
		SessionToken:   token,
		AntiCSRFToken:  csrf,
	}
	return nil
}

// Revoke deletes the current session and issues a fresh anonymous JWT session.
func (s *SessionContext) Revoke(ctx context.Context) error {
	if s.kernel.Handle != "" {
		if err := s.store.Delete(ctx, s.kernel.Handle); err != nil {
			return err
		}
	}
	kernel, err := createAnonymousSession(s.effects, s.cfg, s.names, false)
	if err != nil {
		return err
	}
	s.effects.RemoveHeader(HeaderSessionCreated)
	s.effects.SetHeader(HeaderSessionRevoked, "true")
	s.kernel = kernel
	return nil
}

// RevokeAll deletes every persisted session for the current user and revokes the current session.
func (s *SessionContext) RevokeAll(ctx context.Context) error {
	uid := s.UserID()
	if uid != "" {
		sessions, err := s.store.FindForUser(ctx, uid)
		if err != nil {
			return err
		}
		for _, sess := range sessions {
			if err := s.store.Delete(ctx, sess.Handle); err != nil {
				return err
			}
		}
	}
	return s.Revoke(ctx)
}

// SetPublicData merges keys into publicData, rotates the session token cookie,
// and synchronizes `role` / `roles` changes across all active sessions for the user.
func (s *SessionContext) SetPublicData(ctx context.Context, data map[string]any) error {
	candidate := cloneJSONMap(s.kernel.PublicData)
	if candidate == nil {
		candidate = map[string]any{"userId": nil}
	}
	for k, v := range data {
		if v == nil && k != "userId" {
			delete(candidate, k)
		} else {
			candidate[k] = v
		}
	}
	ownedPub, pubJSON, err := normalizePublicData(candidate)
	if err != nil {
		return err
	}
	if err := s.refreshWith(ctx, ownedPub, pubJSON, true); err != nil {
		return err
	}

	if uid := s.UserID(); uid != "" {
		syncKeys := map[string]any{}
		if v, ok := data["role"]; ok && v != nil {
			syncKeys["role"] = ownedPub["role"]
		}
		if v, ok := data["roles"]; ok && v != nil {
			syncKeys["roles"] = ownedPub["roles"]
		}
		if len(syncKeys) > 0 {
			sessions, err := s.store.FindForUser(ctx, uid)
			if err != nil {
				return err
			}
			for _, sess := range sessions {
				if sess.Handle == s.kernel.Handle {
					continue
				}
				pd, err := decodeJSONObject(sess.PublicData)
				if err != nil {
					return err
				}
				if _, hasUID := pd["userId"]; !hasUID {
					pd["userId"] = uid
				}
				for k, v := range syncKeys {
					pd[k] = v
				}
				pj, err := marshalPublicData(pd)
				if err != nil {
					return err
				}
				if err := s.store.Update(ctx, sess.Handle, SessionWrite{PublicData: &pj}); err != nil && !errors.Is(err, ErrSessionNotFound) {
					return err
				}
			}
		}
	}
	return nil
}

// GetPrivateData reads server-only privateData for the current session handle.
func (s *SessionContext) GetPrivateData(ctx context.Context) (map[string]any, error) {
	if s.kernel.Handle == "" {
		return map[string]any{}, nil
	}
	row, err := s.store.Find(ctx, s.kernel.Handle)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return map[string]any{}, nil
	}
	return decodeJSONObject(row.PrivateData)
}

// SetPrivateData merges keys into server-only privateData for the current session handle.
func (s *SessionContext) SetPrivateData(ctx context.Context, data map[string]any) error {
	if _, err := marshalPrivateData(data); err != nil {
		return err
	}
	expiresAt := s.cfg.now().AddDate(s.cfg.anonYears(), 0, 0)
	if merger, ok := s.store.(privateDataMerger); ok {
		return merger.MergePrivateData(ctx, s.kernel.Handle, data, expiresAt)
	}

	row, err := s.store.Find(ctx, s.kernel.Handle)
	if err != nil {
		return fmt.Errorf("blitzcompat: find private data: %w", err)
	}
	if row == nil {
		privJSON, err := marshalPrivateData(data)
		if err != nil {
			return err
		}
		return s.store.Create(ctx, SessionWrite{
			Handle:      s.kernel.Handle,
			ExpiresAt:   &expiresAt,
			PrivateData: &privJSON,
		})
	}
	existing, err := decodeJSONObject(row.PrivateData)
	if err != nil {
		return err
	}
	for k, v := range data {
		existing[k] = v
	}
	privJSON, err := marshalPrivateData(existing)
	if err != nil {
		return err
	}
	return s.store.Update(ctx, s.kernel.Handle, SessionWrite{PrivateData: &privJSON})
}

func (s *SessionContext) setPublicDataCookie(pubJSON string, expires time.Time) {
	s.effects.SetHeader(HeaderPublicDataToken, "updated")
	s.effects.SetCookie(s.names.PublicData, CreatePublicDataToken(pubJSON), expires)
}

func (s *SessionContext) markCreated() {
	s.effects.RemoveHeader(HeaderSessionRevoked)
	s.effects.SetHeader(HeaderSessionCreated, "true")
}

func (s *SessionContext) refresh(ctx context.Context, publicDataChanged bool) error {
	return s.refreshWith(ctx, s.kernel.PublicData, s.kernel.PublicDataJSON, publicDataChanged)
}

func (s *SessionContext) refreshWith(ctx context.Context, nextPub map[string]any, nextPubJSON string, publicDataChanged bool) error {
	now := s.cfg.now()
	if s.kernel.JWTPayload != nil && s.kernel.JWTPayload.IsAnonymous {
		payload := *s.kernel.JWTPayload
		payload.PublicData = nextPub
		secret, ok := s.cfg.EffectiveSessionSecret()
		if !ok {
			return errors.New("blitzcompat: SESSION_SECRET_KEY is not configured (require >= 32 chars in production, or set AllowDevSecret outside production)")
		}
		token, err := createAnonymousSessionTokenAt(payload, secret, now)
		if err != nil {
			return err
		}
		expiresAt := now.AddDate(s.cfg.anonYears(), 0, 0)
		s.effects.SetCookie(s.names.Anonymous, token, expiresAt)
		s.setPublicDataCookie(nextPubJSON, expiresAt)
		s.effects.SetCookie(s.names.CSRF, s.kernel.AntiCSRFToken, expiresAt)
		s.kernel.PublicData = nextPub
		s.kernel.PublicDataJSON = nextPubJSON
		s.kernel.AnonymousSessionToken = token
		s.kernel.JWTPayload = &payload
		return nil
	}
	if s.kernel.SessionToken == "" {
		return nil
	}
	expiresAt := now.Add(time.Duration(s.cfg.expiryMinutes()) * time.Minute)
	token := s.kernel.SessionToken
	if publicDataChanged {
		token = CreateSessionToken(s.kernel.Handle, nextPubJSON)
	}

	write := SessionWrite{ExpiresAt: &expiresAt}
	if publicDataChanged {
		hashed := Hash256(token)
		pubJSON := nextPubJSON
		write.HashedSessionToken = &hashed
		write.PublicData = &pubJSON
	}
	if err := s.store.Update(ctx, s.kernel.Handle, write); err != nil {
		return err
	}

	s.effects.SetCookie(s.names.Session, token, expiresAt)
	s.setPublicDataCookie(nextPubJSON, expiresAt)
	s.effects.SetCookie(s.names.CSRF, s.kernel.AntiCSRFToken, expiresAt)
	s.kernel.PublicData = nextPub
	s.kernel.PublicDataJSON = nextPubJSON
	s.kernel.SessionToken = token
	return nil
}

func createAnonymousSession(effects *ResponseEffects, cfg SessionConfig, names CookieNames, markCreated bool) (sessionKernel, error) {
	secret, ok := cfg.EffectiveSessionSecret()
	if !ok {
		return sessionKernel{}, errors.New("blitzcompat: SESSION_SECRET_KEY is not configured (require >= 32 chars in production, or set AllowDevSecret outside production)")
	}
	now := cfg.now()
	csrf := CreateAntiCsrfToken()
	handle := GenerateAnonymousSessionHandle()
	pub := map[string]any{"userId": nil}
	pubJSON := `{"userId":null}`
	payload := AnonymousPayload{
		AntiCSRFToken: csrf,
		Handle:        handle,
		IsAnonymous:   true,
		PublicData:    pub,
	}
	token, err := createAnonymousSessionTokenAt(payload, secret, now)
	if err != nil {
		return sessionKernel{}, err
	}
	expiresAt := now.AddDate(cfg.anonYears(), 0, 0)
	effects.SetCookie(names.Anonymous, token, expiresAt)
	effects.SetCookie(names.CSRF, csrf, expiresAt)
	effects.SetHeader(HeaderPublicDataToken, "updated")
	effects.SetCookie(names.PublicData, CreatePublicDataToken(pubJSON), expiresAt)
	effects.ClearCookie(names.Session)
	if markCreated {
		effects.RemoveHeader(HeaderSessionRevoked)
		effects.SetHeader(HeaderSessionCreated, "true")
	}
	return sessionKernel{
		Handle:                handle,
		PublicData:            pub,
		PublicDataJSON:        pubJSON,
		AnonymousSessionToken: token,
		AntiCSRFToken:         csrf,
		JWTPayload:            &payload,
	}, nil
}

func csrfProtected(method string, cfg SessionConfig) bool {
	m := strings.ToUpper(method)
	if m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions {
		return false
	}
	return !cfg.DisableCSRF
}

func constantTimeStringEqual(a, b string) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Manager binds a SessionStore and SessionConfig to resolve Blitz rolling
// sessions and provide HTTP / Laravel middleware.
type Manager struct {
	store SessionStore
	cfg   SessionConfig
	names CookieNames
}

// NewManager creates a Blitz session Manager. If store is nil, an in-memory store is used.
func NewManager(store SessionStore, cfg SessionConfig) *Manager {
	if store == nil {
		store = NewMemorySessionStoreWithClock(cfg.now)
	} else if mem, ok := store.(*MemorySessionStore); ok && cfg.Clock != nil {
		mem.setDefaultClock(cfg.Clock)
	}
	return &Manager{
		store: store,
		cfg:   cfg,
		names: cfg.cookieNames(),
	}
}

// Store returns the manager's underlying SessionStore.
func (m *Manager) Store() SessionStore { return m.store }

// Config returns the manager's SessionConfig.
func (m *Manager) Config() SessionConfig { return m.cfg }

// SessionForRequest resolves an existing opaque/anonymous Blitz session or
// initializes a fresh anonymous JWT session, applying rolling renewal when a
// quarter of the session lifetime has elapsed or publicData changed in storage.
func (m *Manager) SessionForRequest(ctx context.Context, r *http.Request) (*SessionContext, *ResponseEffects, error) {
	effects := NewResponseEffects(r, m.cfg)
	antiCSRF := ""
	if r != nil {
		antiCSRF = r.Header.Get(HeaderCSRF)
	}
	method := http.MethodGet
	if r != nil && r.Method != "" {
		method = strings.ToUpper(r.Method)
	}

	var sessionCookie, anonCookie string
	if r != nil {
		if c, err := r.Cookie(m.names.Session); err == nil {
			sessionCookie = c.Value
		}
		if c, err := r.Cookie(m.names.Anonymous); err == nil {
			anonCookie = c.Value
		}
	}

	now := m.cfg.now()

	// 1. Opaque authenticated session token
	if sessionCookie != "" {
		parsed, err := ParseSessionToken(sessionCookie)
		if err == nil && parsed.Version == SessionTokenVersion0 {
			persisted, findErr := m.store.Find(ctx, parsed.Handle)
			if findErr != nil {
				return nil, effects, findErr
			}
			if persisted != nil && persisted.HashedSessionToken != nil &&
				constantTimeStringEqual(*persisted.HashedSessionToken, Hash256(sessionCookie)) {
				expired := persisted.ExpiresAt != nil && persisted.ExpiresAt.Before(now)
				if !expired {
					if csrfProtected(method, m.cfg) {
						storedCSRF := ""
						if persisted.AntiCSRFToken != nil {
							storedCSRF = *persisted.AntiCSRFToken
						}
						if !constantTimeStringEqual(storedCSRF, antiCSRF) {
							effects.SetHeader(HeaderCSRFError, "true")
							return nil, effects, ErrCSRFTokenMismatch
						}
					}
					pub, err := decodeJSONObject(persisted.PublicData)
					if err != nil {
						return nil, effects, err
					}
					if _, hasUID := pub["userId"]; !hasUID {
						pub["userId"] = nil
					}
					pubJSON := `{"userId":null}`
					if persisted.PublicData != nil && strings.TrimSpace(*persisted.PublicData) != "" {
						pubJSON = *persisted.PublicData
					}
					storedCSRF := ""
					if persisted.AntiCSRFToken != nil {
						storedCSRF = *persisted.AntiCSRFToken
					}
					sc := &SessionContext{
						store:   m.store,
						effects: effects,
						cfg:     m.cfg,
						names:   m.names,
						req:     r,
						kernel: sessionKernel{
							Handle:         parsed.Handle,
							PublicData:     pub,
							PublicDataJSON: pubJSON,
							SessionToken:   sessionCookie,
							AntiCSRFToken:  storedCSRF,
						},
					}
					// Rolling renewal on non-GET/HEAD when publicData changed or >= 25% of expiry elapsed.
					if method != http.MethodGet && method != http.MethodHead {
						pdStr := ""
						if persisted.PublicData != nil {
							pdStr = *persisted.PublicData
						}
						publicDataChanged := Hash256(pdStr) != parsed.HashedPublicData
						lifetime := time.Duration(m.cfg.expiryMinutes()) * time.Minute
						quarterElapsed := persisted.ExpiresAt != nil &&
							persisted.ExpiresAt.Sub(now) <= lifetime*3/4
						if publicDataChanged || quarterElapsed {
							if err := sc.refresh(ctx, publicDataChanged); err != nil {
								return nil, effects, err
							}
						}
					}
					return sc, effects, nil
				}
			}
		}
	}

	// 2. Anonymous JWT session
	if sessionCookie == "" && anonCookie != "" {
		if secret, ok := m.cfg.EffectiveSessionSecret(); ok {
			payload, _ := ParseAnonymousSessionToken(anonCookie, secret)
			if payload != nil {
				if csrfProtected(method, m.cfg) && !constantTimeStringEqual(payload.AntiCSRFToken, antiCSRF) {
					effects.SetHeader(HeaderCSRFError, "true")
					return nil, effects, ErrCSRFTokenMismatch
				}
				ownedPub, pubJSON, err := normalizePublicData(payload.PublicData)
				if err != nil {
					return nil, effects, err
				}
				payload.PublicData = ownedPub
				return &SessionContext{
					store:   m.store,
					effects: effects,
					cfg:     m.cfg,
					names:   m.names,
					req:     r,
					kernel: sessionKernel{
						Handle:                payload.Handle,
						PublicData:            ownedPub,
						PublicDataJSON:        pubJSON,
						AnonymousSessionToken: anonCookie,
						AntiCSRFToken:         payload.AntiCSRFToken,
						JWTPayload:            payload,
					},
				}, effects, nil
			}
		}
	}

	// 3. No valid session -> issue fresh anonymous JWT session.
	kernel, err := createAnonymousSession(effects, m.cfg, m.names, true)
	if err != nil {
		return nil, effects, err
	}
	return &SessionContext{
		store:   m.store,
		effects: effects,
		cfg:     m.cfg,
		names:   m.names,
		req:     r,
		kernel:  kernel,
	}, effects, nil
}

// ClearAllSessionCookies expires all Blitz session cookies (including legacy variants).
func (m *Manager) ClearAllSessionCookies(w http.ResponseWriter, r *http.Request) {
	eff := NewResponseEffects(r, m.cfg)
	for _, name := range AllSessionCookieNames(m.cfg.CookiePrefix) {
		eff.ClearCookie(name)
	}
	eff.ApplyTo(w)
}

type sessionCtxKey struct{}

// WithSession stores sess in ctx.
func WithSession(ctx context.Context, sess *SessionContext) context.Context {
	return context.WithValue(ctx, sessionCtxKey{}, sess)
}

// SessionFromContext retrieves the active *SessionContext attached by Manager.Middleware or WebMiddleware.
func SessionFromContext(ctx context.Context) *SessionContext {
	s, _ := ctx.Value(sessionCtxKey{}).(*SessionContext)
	return s
}

// Middleware wraps an http.Handler to resolve the Blitz session, enforce CSRF on
// mutating requests (returning 403 JSON on mismatch), attach SessionContext to
// r.Context(), and flush Set-Cookie/header effects before writing the response.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, eff, err := m.SessionForRequest(r.Context(), r)
		if err != nil {
			eff.ApplyTo(w)
			status := http.StatusInternalServerError
			if errors.Is(err, ErrCSRFTokenMismatch) {
				status = http.StatusForbidden
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":     err.Error(),
				"errorName": ErrorName(err),
			})
			return
		}
		ew := &EffectsResponseWriter{ResponseWriter: w, Effects: eff}
		next.ServeHTTP(ew, r.WithContext(WithSession(r.Context(), sess)))
		if !ew.wrote {
			eff.ApplyTo(w)
		}
	})
}

// WebMiddleware returns a go.laravel.com/web.Middleware that resolves the Blitz
// session, enforces CSRF, attaches SessionContext to the request context, and
// applies buffered cookies/headers to the *web.Response.
func (m *Manager) WebMiddleware() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		sess, eff, err := m.SessionForRequest(r.Context(), r.Request)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, ErrCSRFTokenMismatch) {
				status = http.StatusForbidden
			}
			res := web.JSON(map[string]string{
				"error":     err.Error(),
				"errorName": ErrorName(err),
			})
			res.Status = status
			eff.ApplyToWebResponse(res)
			return res
		}
		res := next(r.WithContext(WithSession(r.Context(), sess)))
		if res != nil {
			eff.ApplyToWebResponse(res)
		}
		return res
	})
}
