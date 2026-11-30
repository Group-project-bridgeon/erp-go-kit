package security

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// MaxAccessTokenLifetime is the longest accepted exp-iat for a user token.
const MaxAccessTokenLifetime = 15 * time.Minute

// Claims is the user access-token contract issued by Authentication.
type Claims struct {
	UserID uuid.UUID `json:"user_id"`
	Email  string    `json:"email"`
	// A pointer distinguishes a missing/null version from the valid version zero.
	TokenVersion *int32   `json:"token_version"`
	Permissions  []string `json:"permissions"`
	jwt.RegisteredClaims
}

// UnmarshalJSON rejects machine tokens and requires iat, nbf and exp to be
// JSON numbers. The JWT library also accepts numeric strings, which
// Authentication never emits and which are outside this contract.
func (c *Claims) UnmarshalJSON(data []byte) error {
	type plainClaims Claims
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("%w: decode claims: %w", ErrInvalidToken, err)
	}
	for _, name := range []string{"token_kind", "client_id"} {
		if _, ok := fields[name]; ok {
			return fmt.Errorf("%w: machine token claim %q", ErrInvalidToken, name)
		}
	}
	for _, name := range []string{"iat", "nbf", "exp"} {
		var number any
		if err := json.Unmarshal(fields[name], &number); err != nil {
			return fmt.Errorf("%w: %s missing or not JSON", ErrInvalidToken, name)
		}
		if _, ok := number.(float64); !ok {
			return fmt.Errorf("%w: %s is not a number", ErrInvalidToken, name)
		}
	}
	if err := json.Unmarshal(data, (*plainClaims)(c)); err != nil {
		return fmt.Errorf("%w: decode claims: %w", ErrInvalidToken, err)
	}
	return nil
}

// HasAudience reports whether target is one of the token audiences.
func (c Claims) HasAudience(target string) bool {
	for _, a := range c.Audience {
		if a == target {
			return true
		}
	}
	return false
}

// HasPermission reports whether the exact, case-sensitive grant is present.
// There are no wildcards or admin shortcuts.
func (c Claims) HasPermission(permission string) bool {
	for _, grant := range c.Permissions {
		if grant == permission {
			return true
		}
	}
	return false
}

// Validate is called by the JWT library after the standard checks. The
// audience is not checked here: Verifier checks the configured audience.
func (c Claims) Validate() error {
	if c.UserID == uuid.Nil || c.Subject != c.UserID.String() {
		return fmt.Errorf("%w: user_id must be a non-nil UUID equal to sub", ErrInvalidToken)
	}
	if c.TokenVersion == nil || *c.TokenVersion < 0 {
		return fmt.Errorf("%w: token_version must be present and >= 0", ErrInvalidToken)
	}
	if c.Permissions == nil {
		return fmt.Errorf("%w: permissions claim is required", ErrInvalidToken)
	}
	for _, p := range c.Permissions {
		if !validPermission(p) {
			return fmt.Errorf("%w: permission %q is not resource:action", ErrInvalidToken, p)
		}
	}
	if c.IssuedAt == nil || c.NotBefore == nil || c.ExpiresAt == nil {
		return fmt.Errorf("%w: iat, nbf and exp are required", ErrInvalidToken)
	}
	iat, nbf, exp := c.IssuedAt.Time, c.NotBefore.Time, c.ExpiresAt.Time
	if !exp.After(iat) || nbf.Before(iat) || !exp.After(nbf) {
		return fmt.Errorf("%w: iat, nbf and exp are out of order", ErrInvalidToken)
	}
	if exp.Sub(iat) > MaxAccessTokenLifetime {
		return fmt.Errorf("%w: lifetime exceeds %s", ErrInvalidToken, MaxAccessTokenLifetime)
	}
	return nil
}

func validPermission(p string) bool {
	parts := strings.Split(p, ":")
	return len(parts) == 2 && parts[0] != "" && parts[1] != "" &&
		strings.TrimSpace(parts[0]) == parts[0] && strings.TrimSpace(parts[1]) == parts[1]
}
