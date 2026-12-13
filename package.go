package blitzcompat

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	laravel "go.laravel.com"
)

// Config configures the Laravel for Go blitzcompat package.
type Config struct {
	// Pool backs the default PGSessionStore when Store is nil.
	Pool *pgxpool.Pool
	// Store optionally supplies a custom SessionStore (defaults to PGSessionStore
	// if Pool != nil, otherwise MemorySessionStore).
	Store SessionStore
	// TableName overrides DefaultSessionTable ("Session") for PGSessionStore.
	TableName string
	// Session holds Blitz session/cookie/JWT/CSRF settings.
	Session SessionConfig
}

// Package is the Laravel for Go package wrapper for blitzcompat.
type Package struct {
	configure []func(*Config)
	cfg       Config
	manager   *Manager
}

// New creates a new blitzcompat Laravel for Go package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register installs blitzcompat into a Laravel for Go application.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	nodeEnv := strings.ToLower(strings.TrimSpace(env.String("NODE_ENV", env.String("APP_ENV", "development"))))
	cfg := Config{
		TableName: env.String("BLITZ_SESSION_TABLE", DefaultSessionTable),
		Session: SessionConfig{
			SessionSecret:         env.String("SESSION_SECRET_KEY", ""),
			IsProd:                nodeEnv == "production",
			AllowDevSecret:        env.Bool("BLITZ_ALLOW_DEV_SECRET", false),
			DisableCSRF:           env.Bool("BLITZ_DISABLE_CSRF", false),
			DisableSecureCookies:  env.Bool("BLITZ_DISABLE_SECURE_COOKIES", false),
			CookiePrefix:          env.String("BLITZ_COOKIE_PREFIX", DefaultCookiePrefix),
			CookieDomain:          env.String("BLITZ_COOKIE_DOMAIN", ""),
			SameSiteProd:          parseSameSite(env.String("BLITZ_SAMESITE_PROD", "")),
			SessionExpiryMinutes:  env.Int("BLITZ_SESSION_EXPIRY_MINUTES", SessionExpiryMinutes),
			AnonymousSessionYears: env.Int("BLITZ_ANONYMOUS_SESSION_YEARS", AnonymousSessionYears),
			Clock:                 func() time.Time { return time.Now().UTC() },
		},
	}

	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	var store SessionStore
	switch {
	case cfg.Store != nil:
		store = cfg.Store
	case cfg.Pool != nil:
		pgStore, err := NewPGSessionStore(cfg.Pool, cfg.TableName)
		if err != nil {
			return err
		}
		store = pgStore
	default:
		store = NewMemorySessionStoreWithClock(cfg.Session.now)
	}

	p.cfg = cfg
	p.manager = NewManager(store, cfg.Session)

	app.Services(p)
	app.Services(p.manager)
	app.Services(store)
	return nil
}

// Manager returns the configured Blitz session *Manager.
func (p *Package) Manager() *Manager { return p.manager }

// Config returns the active package Config.
func (p *Package) Config() Config { return p.cfg }

// From returns the registered *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// ManagerFrom returns the registered *Manager from ctx.
func ManagerFrom(ctx context.Context) *Manager {
	return laravel.ServicesOf[*Manager](ctx)
}

func parseSameSite(raw string) http.SameSite {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "lax":
		return http.SameSiteLaxMode
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return 0
	}
}
