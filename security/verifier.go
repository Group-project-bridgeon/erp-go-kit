package security

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// VerifierConfig configures a Verifier. All fields are required.
type VerifierConfig struct {
	PublicKey *rsa.PublicKey // Authentication's signing public key
	Issuer    string         // e.g. "erp-auth"
	Audience  string         // e.g. "erp-api"
}

// Verifier verifies user access tokens. It is immutable and safe for
// concurrent use.
type Verifier struct {
	key              *rsa.PublicKey
	issuer, audience string
}

// NewVerifier validates cfg and returns a Verifier.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if !cleanValue(cfg.Issuer) || !cleanValue(cfg.Audience) {
		return nil, fmt.Errorf("%w: issuer and audience are required without surrounding whitespace", ErrInvalidConfig)
	}
	if err := checkRSAPublicKey(cfg.PublicKey); err != nil {
		return nil, fmt.Errorf("new verifier: %w", err)
	}
	return &Verifier{key: cfg.PublicKey, issuer: cfg.Issuer, audience: cfg.Audience}, nil
}

func cleanValue(s string) bool { return s != "" && strings.TrimSpace(s) == s }

// Verify parses and validates raw. On failure it returns an error matching
// ErrExpiredToken (expiry was the only problem) or ErrInvalidToken; the
// wrapped detail is for logs only.
func (v *Verifier) Verify(raw string) (*Claims, error) {
	if v == nil || v.key == nil {
		return nil, fmt.Errorf("%w: verifier is not configured", ErrInvalidToken)
	}
	token, err := jwt.ParseWithClaims(raw, &Claims{}, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodRS256 {
			return nil, ErrInvalidToken
		}
		return v.key, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired(), jwt.WithIssuer(v.issuer), jwt.WithAudience(v.audience), jwt.WithIssuedAt())
	if err != nil {
		if onlyExpired(err) {
			return nil, ErrExpiredToken
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if !token.Valid {
		return nil, ErrInvalidToken
	}
	claims, ok := token.Claims.(*Claims)
	if !ok {
		return nil, fmt.Errorf("%w: unexpected claims type %T", ErrInvalidToken, token.Claims)
	}
	return claims, nil
}

// onlyExpired reports whether expiry is the sole reason err was returned,
// so an expired token with any other defect is still "invalid".
func onlyExpired(err error) bool {
	if !errors.Is(err, jwt.ErrTokenExpired) {
		return false
	}
	for _, other := range []error{ErrInvalidToken, jwt.ErrTokenSignatureInvalid, jwt.ErrTokenMalformed, jwt.ErrTokenInvalidIssuer, jwt.ErrTokenInvalidAudience, jwt.ErrTokenNotValidYet, jwt.ErrTokenUsedBeforeIssued} {
		if errors.Is(err, other) {
			return false
		}
	}
	return true
}
