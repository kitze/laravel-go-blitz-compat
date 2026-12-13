// Package blitzcompat provides a drop-in legacy Blitz.js 0.36 migration and
// compatibility kit for Go and Laravel for Go: `secure-password` 4 libsodium
// Argon2id/Argon2i password verification with transparent rehash callbacks and
// scrypt/bcrypt fallback, `blitz_s*` cookie/HS256 JWT/anti-CSRF rolling session
// management, and CUID v1 generation.
package blitzcompat

import "errors"

// DomainError carries a Blitz.js-compatible error Name so RPC/API error
// formatters can emit `errorName` matching Blitz's built-in auth errors.
type DomainError struct {
	Name    string
	Message string
}

func (e *DomainError) Error() string { return e.Message }

var (
	ErrAuthentication    = &DomainError{Name: "AuthenticationError", Message: "You must be logged in to access this"}
	ErrAuthorization     = &DomainError{Name: "AuthorizationError", Message: "You are not authorized to access this"}
	ErrCSRFTokenMismatch = &DomainError{Name: "CSRFTokenMismatchError", Message: "CSRF token mismatch"}
	ErrNotFound          = &DomainError{Name: "NotFoundError", Message: "Not found"}
	ErrEmailExists       = &DomainError{Name: "EmailExistsError", Message: "This email is already being used"}
	ErrResetPassword     = &DomainError{Name: "ResetPasswordError", Message: "Reset password link is invalid or it has expired."}
)

// ErrorName returns the Blitz domain error name if err wraps a *DomainError.
func ErrorName(err error) string {
	var de *DomainError
	if errors.As(err, &de) && de != nil {
		return de.Name
	}
	return ""
}
