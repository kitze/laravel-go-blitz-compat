package blitzcompat

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// AnonymousPayload is embedded under the `"blitzjs"` claim in Blitz anonymous JWT cookies.
type AnonymousPayload struct {
	AntiCSRFToken string         `json:"antiCSRFToken"`
	Handle        string         `json:"handle"`
	IsAnonymous   bool           `json:"isAnonymous"`
	PublicData    map[string]any `json:"publicData"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type anonymousJWTClaims struct {
	Blitzjs AnonymousPayload `json:"blitzjs"`
	Iat     int64            `json:"iat"`
	Iss     string           `json:"iss"`
	Aud     string           `json:"aud"`
	Sub     string           `json:"sub"`
}

// CreateAnonymousSessionToken signs an HS256 JWT identical to Blitz.js / jose SignJWT.
func CreateAnonymousSessionToken(payload AnonymousPayload, secret string) (string, error) {
	return createAnonymousSessionTokenAt(payload, secret, time.Now().UTC())
}

func createAnonymousSessionTokenAt(payload AnonymousPayload, secret string, now time.Time) (string, error) {
	if secret == "" {
		return "", errors.New("blitzcompat: empty session secret")
	}
	payload.IsAnonymous = true
	hdrBytes, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	claimsBytes, err := json.Marshal(anonymousJWTClaims{
		Blitzjs: payload,
		Iat:     now.Unix(),
		Iss:     JWTIssuer,
		Aud:     JWTAudience,
		Sub:     JWTAnonymousSubject,
	})
	if err != nil {
		return "", err
	}
	encodedHdr := base64.RawURLEncoding.EncodeToString(hdrBytes)
	encodedClaims := base64.RawURLEncoding.EncodeToString(claimsBytes)
	signingInput := encodedHdr + "." + encodedClaims

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

// ParseAnonymousSessionToken verifies and decodes an HS256 Blitz anonymous JWT.
// Invalid, tampered, or non-HS256 tokens return (nil, nil).
func ParseAnonymousSessionToken(token, secret string) (*AnonymousPayload, error) {
	if token == "" || secret == "" {
		return nil, nil
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "HS256" {
		return nil, nil
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, nil
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(sig, expectedSig) {
		return nil, nil
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil
	}
	var claims anonymousJWTClaims
	dec := json.NewDecoder(bytes.NewReader(claimsBytes))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		return nil, nil
	}
	if claims.Iss != JWTIssuer || claims.Aud != JWTAudience || claims.Sub != JWTAnonymousSubject {
		return nil, nil
	}
	if !claims.Blitzjs.IsAnonymous || claims.Blitzjs.Handle == "" || claims.Blitzjs.AntiCSRFToken == "" {
		return nil, nil
	}
	if claims.Blitzjs.PublicData == nil {
		claims.Blitzjs.PublicData = map[string]any{"userId": nil}
	}
	out := claims.Blitzjs
	return &out, nil
}
