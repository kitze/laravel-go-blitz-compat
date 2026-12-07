# laravel-go-blitz-compat

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-blitz-compat.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-blitz-compat)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Drop-in legacy **Blitz.js 0.36** migration and compatibility kit for Go and [Laravel for Go (`go.laravel.com`)](https://go.laravel.com): `secure-password` 4 libsodium Argon2id/Argon2i password hashing & verification with transparent rehash callbacks, `blitz_s*` rolling cookie/HS256 JWT/anti-CSRF session management, and CUID v1 generation.

## Installation

```bash
go get github.com/kitze/laravel-go-blitz-compat
```

## Key Features

- **Exact `secure-password` 4 password parity**: verifies and produces Blitz's 128-byte NUL-padded Base64 libsodium PHC Argon2id (`v=19, m=65536, t=2, p=1`) hashes, guaranteeing both zero-forced-reset migrations and safe rollbacks.
- **Legacy fallback + transparent rehash callbacks**: verifies legacy Argon2i, weak Argon2id, raw PHC strings, bcrypt (`$2a$`/`$2b$`/`$2y$`), and BetterAuth scrypt (`<hexSalt>:<hexKey>`) hashes, invoking `VerifyAndRehash` / `VerifyAndRehashWith` to upgrade hashes seamlessly on login.
- **Full `blitz_s*` rolling session manager**: opaque authenticated sessions (`blitz_sSessionToken`), HS256 anonymous JWT cookies (`blitz_sAnonymousSessionToken`), Base64 public data cookie (`blitz_sPublicDataToken`), anti-CSRF header/cookie checks (`blitz_sAntiCsrfToken` + `anti-csrf`), 25% rolling expiry renewal, cross-session role sync, and `PGSessionStore` targeting Prisma's `"Session"` table.
- **CUID v1 generator**: concurrency-safe `GenerateCUID()` matching `/^c[a-z0-9]{24}$/` with timestamp, atomic counter, process/host fingerprint, and crypto randomness.
- **Laravel for Go integration**: `blitzcompat.New()` + `Manager.WebMiddleware()` + standard `net/http` `Manager.Middleware(...)`.

## Usage

### Password Verification & Transparent Rehash

```go
rehashed, err := blitzcompat.VerifyAndRehash(ctx, user.HashedPassword, inputPassword, func(ctx context.Context, newHash string) error {
	return userRepo.UpdatePasswordHash(ctx, user.ID, newHash)
})
if errors.Is(err, blitzcompat.ErrAuthentication) {
	// invalid credentials
}
```

### Rolling Session Manager & Laravel for Go Integration

```go
package bootstrap

import (
	blitzcompat "github.com/kitze/laravel-go-blitz-compat"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			blitzcompat.New(func(c *blitzcompat.Config) {
				c.Pool = dbPool // persists in Prisma's "Session" table
			}),
		},
	}
}

// Attach to routes via:
// mgr := blitzcompat.ManagerFrom(ctx)
// route.Post("/api/action", handler.Through(mgr.WebMiddleware()))
```

### CUID v1 Generation

```go
id := blitzcompat.GenerateCUID() // e.g. "cm9x8a1b20001ab3cdef45678"
```

## API Overview

| Symbol | Purpose |
| --- | --- |
| `HashPassword` / `VerifyPassword` | Blitz `secure-password` 4 128-byte NUL-padded Base64 Argon2id + Argon2i/bcrypt/scrypt fallback |
| `VerifyAndRehash` / `VerifyAndRehashWith` | Verify password and transparently upgrade weak/legacy hashes via callback |
| `NewManager` / `SessionForRequest` | `blitz_s*` cookie, HS256 anonymous JWT, anti-CSRF, and rolling 25% expiry session manager |
| `NewPGSessionStore` / `NewMemorySessionStore` | PostgreSQL `"Session"` store and concurrency-safe in-memory store |
| `Manager.Middleware` / `Manager.WebMiddleware` | Standard `net/http` and `go.laravel.com/web` session & CSRF middleware |
| `GenerateCUID` / `IsValidCUID` | Prisma/Blitz-compatible CUID v1 generator (`/^c[a-z0-9]{24}$/`) |
| `New(configure...)` / `From(ctx)` / `ManagerFrom(ctx)` | Laravel for Go `laravel.Package` integration |

## Verification

```bash
go vet ./...
go test -count=1 -race ./...
```

## License

MIT — see [LICENSE](LICENSE).
