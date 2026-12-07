package blitzcompat

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// DefaultCookiePrefix is Blitz.js 0.36's default cookie prefix.
	DefaultCookiePrefix = "blitz"

	CookieAnonymous  = DefaultCookiePrefix + "_sAnonymousSessionToken"
	CookieCSRF       = DefaultCookiePrefix + "_sAntiCsrfToken"
	CookiePublicData = DefaultCookiePrefix + "_sPublicDataToken"
	CookieSession    = DefaultCookiePrefix + "_sSessionToken"

	HeaderCSRF            = "anti-csrf"
	HeaderCSRFError       = "csrf-error"
	HeaderPublicDataToken = "public-data-token"
	HeaderSessionCreated  = "session-created"
	HeaderSessionRevoked  = "session-revoked"

	TokenSeparator          = ";"
	HandleSeparator         = ":"
	SessionTypeOpaqueSimple = "ots"
	SessionTypeAnonymousJWT = "ajwt"
	SessionTokenVersion0    = "v0"
	DefaultTokenLength      = 32
	SessionExpiryMinutes    = 30 * 24 * 60
	AnonymousSessionYears   = 30
	JWTNamespace            = "blitzjs"
	JWTIssuer               = "blitzjs"
	JWTAudience             = "blitzjs"
	JWTAnonymousSubject     = "anonymous"
)

const (
	nanoidAlphabet = "useandom-26T198340PX75pxJACKVERYMINDBUSHWOLF_GQZbfghjklqvwyzrict"
	base36Alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
	cuidMod        = uint64(36 * 36 * 36 * 36) // 1,679,616 (4 base36 chars)
)

var (
	cuidCounter     atomic.Uint64
	cuidFingerprint = computeCUIDFingerprint()
	cuidRegex       = regexp.MustCompile(`^c[a-z0-9]{24}$`)
)

func computeCUIDFingerprint() string {
	pid := uint64(os.Getpid())
	host, _ := os.Hostname()
	var hostSum uint64 = uint64(len(host)) + 36
	for i := 0; i < len(host); i++ {
		hostSum += uint64(host[i])
	}
	return padBase36(pid%1296, 2) + padBase36(hostSum%1296, 2)
}

func padBase36(n uint64, width int) string {
	s := big.NewInt(0).SetUint64(n).Text(36)
	if len(s) > width {
		return s[len(s)-width:]
	}
	if len(s) < width {
		return strings.Repeat("0", width-len(s)) + s
	}
	return s
}

// Hash256 returns the lowercase hex SHA-256 digest of input.
func Hash256(input string) string {
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}

// GenerateToken returns a cryptographically random URL-safe nanoid token.
func GenerateToken(length int) string {
	if length <= 0 {
		length = DefaultTokenLength
	}
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		panic("blitzcompat: crypto/rand failed: " + err.Error())
	}
	out := make([]byte, length)
	for i, v := range b {
		out[i] = nanoidAlphabet[v&63]
	}
	return string(out)
}

// GenerateCUID generates a Prisma/Blitz-compatible CUID v1 string matching
// `/^c[a-z0-9]{24}$/` (1-byte 'c' + 8-char timestamp + 4-char atomic counter +
// 4-char process/host fingerprint + 8-char cryptographic random base36).
func GenerateCUID() string {
	ms := uint64(time.Now().UnixMilli())
	ts := padBase36(ms, 8)
	cnt := padBase36((cuidCounter.Add(1)-1)%cuidMod, 4)

	rnd := make([]byte, 8)
	if _, err := rand.Read(rnd); err != nil {
		panic("blitzcompat: crypto/rand failed: " + err.Error())
	}
	var sb strings.Builder
	sb.Grow(25)
	sb.WriteByte('c')
	sb.WriteString(ts)
	sb.WriteString(cnt)
	sb.WriteString(cuidFingerprint)
	for _, v := range rnd {
		sb.WriteByte(base36Alphabet[int(v)%len(base36Alphabet)])
	}
	return sb.String()
}

// IsValidCUID reports whether s matches the CUID v1 pattern `/^c[a-z0-9]{24}$/`.
func IsValidCUID(s string) bool {
	return cuidRegex.MatchString(s)
}

// ToBase64 encodes input with standard Base64.
func ToBase64(input string) string {
	return base64.StdEncoding.EncodeToString([]byte(input))
}

// FromBase64 decodes standard, URL-safe, or unpadded Base64 strings.
func FromBase64(input string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		norm := strings.NewReplacer("-", "+", "_", "/").Replace(input)
		if rem := len(norm) % 4; rem != 0 {
			norm += strings.Repeat("=", 4-rem)
		}
		b, err = base64.StdEncoding.DecodeString(norm)
		if err != nil {
			return "", err
		}
	}
	return string(b), nil
}

// GenerateEssentialSessionHandle generates an opaque authenticated session handle (`<nanoid>:ots`).
func GenerateEssentialSessionHandle() string {
	return GenerateToken(DefaultTokenLength) + HandleSeparator + SessionTypeOpaqueSimple
}

// GenerateAnonymousSessionHandle generates an anonymous JWT session handle (`<nanoid>:ajwt`).
func GenerateAnonymousSessionHandle() string {
	return GenerateToken(DefaultTokenLength) + HandleSeparator + SessionTypeAnonymousJWT
}

// CreateSessionToken produces `base64("handle;random;sha256(publicDataJSON);v0")`.
func CreateSessionToken(handle, publicDataJSON string) string {
	raw := strings.Join([]string{
		handle,
		GenerateToken(DefaultTokenLength),
		Hash256(publicDataJSON),
		SessionTokenVersion0,
	}, TokenSeparator)
	return ToBase64(raw)
}

// ParsedSessionToken contains the decoded components of a Blitz opaque session cookie.
type ParsedSessionToken struct {
	Handle           string
	ID               string
	HashedPublicData string
	Version          string
}

// ParseSessionToken decodes and validates a Blitz opaque session cookie value.
func ParseSessionToken(token string) (ParsedSessionToken, error) {
	decoded, err := FromBase64(token)
	if err != nil {
		return ParsedSessionToken{}, ErrAuthentication
	}
	parts := strings.Split(decoded, TokenSeparator)
	if len(parts) < 4 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return ParsedSessionToken{}, ErrAuthentication
	}
	return ParsedSessionToken{
		Handle:           parts[0],
		ID:               parts[1],
		HashedPublicData: parts[2],
		Version:          parts[3],
	}, nil
}

// IsMalformedSessionToken reports whether token cannot be parsed as a valid Blitz session token.
func IsMalformedSessionToken(token string) bool {
	_, err := ParseSessionToken(token)
	return err != nil
}

// CreatePublicDataToken encodes publicDataJSON as Base64 for the `_sPublicDataToken` cookie.
func CreatePublicDataToken(publicDataJSON string) string {
	return ToBase64(publicDataJSON)
}

// CreateAntiCsrfToken generates a 32-character nanoid anti-CSRF token.
func CreateAntiCsrfToken() string {
	return GenerateToken(DefaultTokenLength)
}
