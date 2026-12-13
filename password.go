package blitzcompat

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

// PasswordCheck describes the result of a successful VerifyPassword check.
type PasswordCheck string

const (
	// PasswordValid indicates the stored hash is valid and meets current Blitz
	// `secure-password` 4 Argon2id parameters.
	PasswordValid PasswordCheck = "valid"

	// PasswordValidNeedsRehash indicates the password matched a weaker or legacy
	// format (weak Argon2id, Argon2i, raw PHC, bcrypt, or BetterAuth scrypt)
	// and should be transparently rehashed on login.
	PasswordValidNeedsRehash PasswordCheck = "valid-needs-rehash"
)

// Blitz.js 0.36 stored passwords via `secure-password` 4: libsodium
// crypto_pwhash_str (argon2id, opslimit 2, memlimit 64 MiB, parallelism 1,
// 16-byte salt, 32-byte key) written into a 128-byte NUL-padded buffer and
// standard base64-encoded.
const (
	BlitzHashBytes  = 128
	ArgonOpsLimit   = uint32(2)
	ArgonMemLimitKB = uint32(65536)
	ArgonThreads    = uint8(1)
	ArgonSaltLen    = 16
	ArgonKeyLen     = uint32(32)
)

// HashPassword produces the exact 128-byte NUL-padded Base64 Argon2id string
// compatible with Blitz.js `secure-password` 4 and `@node-rs/argon2`, ensuring
// both forward and rollback compatibility with legacy Node.js deployments.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", ErrAuthentication
	}
	salt := make([]byte, ArgonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("blitzcompat: generate salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, ArgonOpsLimit, ArgonMemLimitKB, ArgonThreads, ArgonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Key := base64.RawStdEncoding.EncodeToString(key)
	phc := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, ArgonMemLimitKB, ArgonOpsLimit, ArgonThreads, b64Salt, b64Key)

	buf := make([]byte, BlitzHashBytes)
	if len(phc) > BlitzHashBytes {
		return "", errors.New("blitzcompat: argon2id PHC string exceeds 128 bytes")
	}
	copy(buf, []byte(phc))
	return base64.StdEncoding.EncodeToString(buf), nil
}

// VerifyPassword verifies a stored password hash against a plaintext password.
// Supported formats:
//  1. Blitz `secure-password` 4 128-byte NUL-padded Base64 PHC Argon2id / Argon2i.
//  2. Raw (unwrapped) PHC Argon2id / Argon2i strings (returns PasswordValidNeedsRehash).
//  3. Bcrypt (`$2a$`, `$2b$`, `$2y$`) (returns PasswordValidNeedsRehash).
//  4. BetterAuth scrypt (`<32-hex-salt>:<128-hex-key>`, N=16384, r=16, p=1) (returns PasswordValidNeedsRehash).
//
// Rejects empty, UUID, or malformed stored values with ErrAuthentication.
func VerifyPassword(storedHash, password string) (PasswordCheck, error) {
	if storedHash == "" || password == "" {
		return "", ErrAuthentication
	}

	// 1. Primary path: Blitz Base64-encoded 128-byte NUL-padded PHC string.
	if decoded, ok := decodeBase64Latin1(storedHash); ok {
		trimmed := strings.TrimRight(decoded, "\x00")
		if strings.HasPrefix(trimmed, "$argon2") {
			check, ok := verifyArgon2PHC(trimmed, password)
			if !ok {
				return "", ErrAuthentication
			}
			return check, nil
		}
	}

	// 2. Fallback: raw PHC argon2 string (not wrapped in 128-byte base64).
	if strings.HasPrefix(storedHash, "$argon2") {
		if _, ok := verifyArgon2PHC(storedHash, password); ok {
			return PasswordValidNeedsRehash, nil
		}
		return "", ErrAuthentication
	}

	// 3. Fallback: bcrypt ($2a$, $2b$, $2y$).
	if strings.HasPrefix(storedHash, "$2a$") || strings.HasPrefix(storedHash, "$2b$") || strings.HasPrefix(storedHash, "$2y$") {
		if err := bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(password)); err == nil {
			return PasswordValidNeedsRehash, nil
		}
		return "", ErrAuthentication
	}

	// 4. Fallback: BetterAuth scrypt `<hexSalt>:<hexKey>` (16-byte salt hex = 32 chars, 64-byte key hex = 128 chars).
	if saltHex, keyHex, ok := strings.Cut(storedHash, ":"); ok && len(saltHex) == 32 && len(keyHex) == 128 {
		if verifyBetterAuthScrypt(saltHex, keyHex, password) {
			return PasswordValidNeedsRehash, nil
		}
		return "", ErrAuthentication
	}

	return "", ErrAuthentication
}

// RehashCallback persists a newly computed password hash after a successful
// verification of a legacy or weak hash.
type RehashCallback func(ctx context.Context, newHash string) error

// HasherFunc produces a replacement password hash during transparent rehashing.
type HasherFunc func(password string) (string, error)

// VerifyAndRehash verifies storedHash against password and, when the hash is
// valid but needs upgrading (PasswordValidNeedsRehash), transparently hashes
// password using HashPassword and invokes onRehash to persist the upgrade.
func VerifyAndRehash(ctx context.Context, storedHash, password string, onRehash RehashCallback) (rehashed bool, err error) {
	return VerifyAndRehashWith(ctx, storedHash, password, HashPassword, onRehash)
}

// VerifyAndRehashWith works like VerifyAndRehash with a custom target hasher
// when storedHash needs upgrading (PasswordValidNeedsRehash). To unconditionally
// migrate already-current Blitz hashes into a new target format, use VerifyAndMigrate.
func VerifyAndRehashWith(ctx context.Context, storedHash, password string, hasher HasherFunc, onRehash RehashCallback) (rehashed bool, err error) {
	return verifyAndRehash(ctx, storedHash, password, hasher, onRehash, false)
}

// VerifyAndMigrate verifies storedHash against password and unconditionally
// rehashes using hasher (defaulting to HashPassword if nil) and invokes onRehash,
// even when storedHash already satisfies current Blitz Argon2id parameters.
func VerifyAndMigrate(ctx context.Context, storedHash, password string, hasher HasherFunc, onRehash RehashCallback) (rehashed bool, err error) {
	return verifyAndRehash(ctx, storedHash, password, hasher, onRehash, true)
}

func verifyAndRehash(ctx context.Context, storedHash, password string, hasher HasherFunc, onRehash RehashCallback, force bool) (rehashed bool, err error) {
	check, err := VerifyPassword(storedHash, password)
	if err != nil {
		return false, err
	}
	if onRehash == nil || (!force && check != PasswordValidNeedsRehash) {
		return false, nil
	}
	if hasher == nil {
		hasher = HashPassword
	}
	newHash, err := hasher(password)
	if err != nil {
		return false, err
	}
	if err := onRehash(ctx, newHash); err != nil {
		return false, err
	}
	return true, nil
}

func decodeBase64Latin1(s string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(s)
		if err != nil {
			return "", false
		}
	}
	return string(b), true
}

func decodeArgonB64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	return base64.RawStdEncoding.DecodeString(s)
}

func verifyArgon2PHC(phc, password string) (PasswordCheck, bool) {
	parts := strings.Split(phc, "$")
	if len(parts) < 5 || parts[0] != "" {
		return "", false
	}
	alg := parts[1]
	if alg != "argon2id" && alg != "argon2i" {
		return "", false
	}

	var paramPart, saltPart, hashPart string
	if len(parts) == 6 && strings.HasPrefix(parts[2], "v=") {
		v, err := strconv.Atoi(strings.TrimPrefix(parts[2], "v="))
		if err != nil || v != argon2.Version {
			return "", false
		}
		paramPart, saltPart, hashPart = parts[3], parts[4], parts[5]
	} else if len(parts) == 5 {
		paramPart, saltPart, hashPart = parts[2], parts[3], parts[4]
	} else {
		return "", false
	}

	var mem uint32
	var ops uint32
	var threads uint8
	for _, kv := range strings.Split(paramPart, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return "", false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return "", false
		}
		switch k {
		case "m":
			mem = uint32(n)
		case "t":
			ops = uint32(n)
		case "p":
			if n == 0 || n > 255 {
				return "", false
			}
			threads = uint8(n)
		}
	}
	if mem == 0 || ops == 0 || threads == 0 {
		return "", false
	}

	salt, err := decodeArgonB64(saltPart)
	if err != nil || len(salt) == 0 {
		return "", false
	}
	expected, err := decodeArgonB64(hashPart)
	if err != nil || len(expected) == 0 {
		return "", false
	}

	var derived []byte
	switch alg {
	case "argon2id":
		derived = argon2.IDKey([]byte(password), salt, ops, mem, threads, uint32(len(expected)))
	case "argon2i":
		derived = argon2.Key([]byte(password), salt, ops, mem, threads, uint32(len(expected)))
	}

	if subtle.ConstantTimeCompare(derived, expected) != 1 {
		return "", false
	}

	if alg != "argon2id" || mem < ArgonMemLimitKB || ops < ArgonOpsLimit {
		return PasswordValidNeedsRehash, true
	}
	return PasswordValid, true
}

func verifyBetterAuthScrypt(saltHex, keyHex, password string) bool {
	if _, err := hex.DecodeString(saltHex); err != nil {
		return false
	}
	expected, err := hex.DecodeString(keyHex)
	if err != nil {
		return false
	}
	// BetterAuth uses the hex string salt directly as UTF-8 bytes with N=16384, r=16, p=1, keyLen=64.
	derived, err := scrypt.Key([]byte(password), []byte(saltHex), 16384, 16, 1, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derived, expected) == 1
}
