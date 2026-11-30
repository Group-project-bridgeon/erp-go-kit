package security

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// BearerToken extracts the token from the Authorization header values.
// Exactly one "Bearer <token>" header is accepted; the scheme is
// case-insensitive.
func BearerToken(headerValues []string) (string, error) {
	if len(headerValues) == 0 {
		return "", ErrMissingAuthorization
	}
	if len(headerValues) > 1 {
		return "", ErrMalformedAuthorization
	}
	header := strings.TrimSpace(headerValues[0])
	if header == "" {
		return "", ErrMissingAuthorization
	}
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", ErrMalformedAuthorization
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", ErrMissingToken
	}
	return token, nil
}

// Authenticate extracts the bearer token and verifies it.
func Authenticate(v *Verifier, headerValues []string) (*Claims, error) {
	raw, err := BearerToken(headerValues)
	if err != nil {
		return nil, err
	}
	claims, err := v.Verify(raw)
	if err != nil {
		return nil, fmt.Errorf("authenticate: %w", err)
	}
	return claims, nil
}

// Authorize requires every permission in required. An empty required list
// is denied: operations without a policy are forbidden by default.
func Authorize(c *Claims, required []string) error {
	if c == nil || len(required) == 0 {
		return ErrForbidden
	}
	for _, p := range required {
		if !c.HasPermission(p) {
			return fmt.Errorf("%w: missing %q", ErrForbidden, p)
		}
	}
	return nil
}

// UnauthorizedMessage maps an authentication error to the fixed, safe
// message sent to clients. Internal detail is never included.
func UnauthorizedMessage(err error) string {
	switch {
	case errors.Is(err, ErrMissingAuthorization):
		return ErrMissingAuthorization.Error()
	case errors.Is(err, ErrMalformedAuthorization):
		return ErrMalformedAuthorization.Error()
	case errors.Is(err, ErrMissingToken):
		return ErrMissingToken.Error()
	case errors.Is(err, ErrExpiredToken):
		return ErrExpiredToken.Error()
	default:
		return "invalid or malformed token"
	}
}

type claimsKey struct{}

// WithClaims returns a copy of ctx carrying the verified claims.
func WithClaims(ctx context.Context, c *Claims) context.Context {
	return context.WithValue(ctx, claimsKey{}, c)
}

// ClaimsFromContext returns the verified claims stored by WithClaims.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(claimsKey{}).(*Claims)
	return c, ok && c != nil
}
