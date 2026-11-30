package security_test

import (
	"crypto/rsa"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Group-project-bridgeon/erp-go-kit/internal/testtoken"
	"github.com/Group-project-bridgeon/erp-go-kit/security"
)

func newVerifier(t *testing.T, key *rsa.PrivateKey, audience string) *security.Verifier {
	t.Helper()
	v, err := security.NewVerifier(security.VerifierConfig{PublicKey: &key.PublicKey, Issuer: testtoken.Issuer, Audience: audience})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

type contractCase struct {
	name   string
	change func(jwt.MapClaims)
	method jwt.SigningMethod
	key    any
	want   error // nil = valid
}

// TestJWTContract is ported from the services' jwt_test.go and extended so
// every case also asserts which sentinel error is returned.
func TestJWTContract(t *testing.T) {
	key := testtoken.Key(t)
	wrongKey := testtoken.Key(t)
	v := newVerifier(t, key, testtoken.Audience)
	inv := security.ErrInvalidToken
	now := time.Now().Unix()

	cases := []contractCase{
		{name: "valid"},
		{name: "multi audience valid", change: func(c jwt.MapClaims) { c["aud"] = []string{"erp-api", "erp-catalog"} }},
		{name: "single string audience valid", change: func(c jwt.MapClaims) { c["aud"] = "erp-api" }},
		{name: "empty permissions authenticated", change: func(c jwt.MapClaims) { c["permissions"] = []string{} }},
		{name: "zero lifetime boundary 15m valid", change: func(c jwt.MapClaims) { c["exp"] = now + 900 }},
		{name: "expired", change: func(c jwt.MapClaims) { c["iat"] = now - 600; c["nbf"] = c["iat"]; c["exp"] = now - 1 }, want: security.ErrExpiredToken},
		{name: "expired with lifetime over 15m is invalid", change: func(c jwt.MapClaims) { c["iat"] = now - 1000; c["nbf"] = c["iat"]; c["exp"] = now - 1 }, want: inv},
		{name: "expired and wrong issuer is invalid", change: func(c jwt.MapClaims) {
			c["iat"] = now - 600
			c["nbf"] = c["iat"]
			c["exp"] = now - 1
			c["iss"] = "other"
		}, want: inv},
		{name: "expired with bad signature is invalid", change: func(c jwt.MapClaims) { c["iat"] = now - 600; c["nbf"] = c["iat"]; c["exp"] = now - 1 }, key: wrongKey, want: inv},
		{name: "wrong key", key: wrongKey, want: inv},
		{name: "HS256", method: jwt.SigningMethodHS256, key: []byte("test-only-secret"), want: inv},
		{name: "none", method: jwt.SigningMethodNone, key: jwt.UnsafeAllowNoneSignatureType, want: inv},
		{name: "RS512", method: jwt.SigningMethodRS512, want: inv},
		{name: "PS256", method: jwt.SigningMethodPS256, want: inv},
		{name: "machine kind rejected", change: func(c jwt.MapClaims) { c["token_kind"] = "machine" }, want: inv},
		{name: "machine client rejected", change: func(c jwt.MapClaims) { c["client_id"] = testtoken.UserID }, want: inv},
		{name: "future nbf", change: func(c jwt.MapClaims) { c["nbf"] = now + 60 }, want: inv},
		{name: "future iat", change: func(c jwt.MapClaims) { c["iat"] = now + 60; c["nbf"] = c["iat"] }, want: inv},
		{name: "string timestamp", change: func(c jwt.MapClaims) { c["iat"] = "123" }, want: inv},
		{name: "wrong issuer", change: func(c jwt.MapClaims) { c["iss"] = "other" }, want: inv},
		{name: "wrong audience", change: func(c jwt.MapClaims) { c["aud"] = "other" }, want: inv},
		{name: "empty audience list", change: func(c jwt.MapClaims) { c["aud"] = []string{} }, want: inv},
		{name: "long lifetime", change: func(c jwt.MapClaims) { c["exp"] = now + 901 }, want: inv},
		{name: "nbf before iat", change: func(c jwt.MapClaims) { c["nbf"] = now - 1 }, want: inv},
		{name: "exp equals iat", change: func(c jwt.MapClaims) { c["exp"] = c["iat"] }, want: inv},
		{name: "nbf equals exp", change: func(c jwt.MapClaims) { c["nbf"] = c["exp"] }, want: inv},
		{name: "subject mismatch", change: func(c jwt.MapClaims) { c["sub"] = "other" }, want: inv},
		{name: "invalid UUID", change: func(c jwt.MapClaims) { c["user_id"] = "bad" }, want: inv},
		{name: "nil UUID", change: func(c jwt.MapClaims) { c["user_id"] = "00000000-0000-0000-0000-000000000000"; c["sub"] = c["user_id"] }, want: inv},
		{name: "negative version", change: func(c jwt.MapClaims) { c["token_version"] = -1 }, want: inv},
		{name: "string version", change: func(c jwt.MapClaims) { c["token_version"] = "0" }, want: inv},
		{name: "fractional version", change: func(c jwt.MapClaims) { c["token_version"] = 0.5 }, want: inv},
		{name: "overflow version", change: func(c jwt.MapClaims) { c["token_version"] = int64(1) << 32 }, want: inv},
		{name: "null permissions", change: func(c jwt.MapClaims) { c["permissions"] = nil }, want: inv},
		{name: "string permissions", change: func(c jwt.MapClaims) { c["permissions"] = "catalog.products:read" }, want: inv},
		{name: "numeric permission", change: func(c jwt.MapClaims) { c["permissions"] = []any{1} }, want: inv},
		{name: "malformed permission", change: func(c jwt.MapClaims) { c["permissions"] = []string{"catalog:products:read"} }, want: inv},
		{name: "padded permission", change: func(c jwt.MapClaims) { c["permissions"] = []string{" catalog.products:read"} }, want: inv},
		{name: "empty action", change: func(c jwt.MapClaims) { c["permissions"] = []string{"catalog.products:"} }, want: inv},
	}
	for _, field := range []string{"iss", "aud", "sub", "user_id", "token_version", "permissions", "iat", "nbf", "exp"} {
		field := field
		cases = append(cases,
			contractCase{name: "missing " + field, change: func(c jwt.MapClaims) { delete(c, field) }, want: inv},
			contractCase{name: "null " + field, change: func(c jwt.MapClaims) { c[field] = nil }, want: inv},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := testtoken.Claims()
			claims["iat"], claims["nbf"], claims["exp"] = now, now, now+900
			if tc.change != nil {
				tc.change(claims)
			}
			method := tc.method
			if method == nil {
				method = jwt.SigningMethodRS256
			}
			var signingKey any = key
			if tc.key != nil {
				signingKey = tc.key
			}
			raw, err := jwt.NewWithClaims(method, claims).SignedString(signingKey)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			got, err := v.Verify(raw)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				if got.UserID.String() != testtoken.UserID {
					t.Fatalf("user id = %s", got.UserID)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if tc.want == security.ErrInvalidToken && errors.Is(err, security.ErrExpiredToken) {
				t.Fatalf("invalid token must not also report expired: %v", err)
			}
			if got != nil {
				t.Fatal("claims returned with error")
			}
		})
	}

	for _, raw := range []string{"", "not.jwt", "a.b.c", strings.Repeat("a", 10000)} {
		if _, err := v.Verify(raw); !errors.Is(err, security.ErrInvalidToken) {
			t.Fatalf("malformed %q: want ErrInvalidToken, got %v", raw[:min(len(raw), 10)], err)
		}
	}
}

// The audience comes from configuration, not a hardcoded "erp-api".
func TestAudienceFromConfig(t *testing.T) {
	key := testtoken.Key(t)
	v := newVerifier(t, key, "erp-catalog")
	claims := testtoken.Claims()
	claims["aud"] = []string{"erp-catalog"}
	if _, err := v.Verify(testtoken.Sign(t, key, claims)); err != nil {
		t.Fatalf("configured audience rejected: %v", err)
	}
	if _, err := v.Verify(testtoken.Sign(t, key, testtoken.Claims())); !errors.Is(err, security.ErrInvalidToken) {
		t.Fatalf("erp-api token accepted by erp-catalog verifier: %v", err)
	}
}

func TestNilVerifier(t *testing.T) {
	var v *security.Verifier
	if _, err := v.Verify("a.b.c"); !errors.Is(err, security.ErrInvalidToken) {
		t.Fatalf("got %v", err)
	}
}

func TestNewVerifierConfig(t *testing.T) {
	key := testtoken.Key(t)
	for _, tc := range []struct {
		name string
		cfg  security.VerifierConfig
		want error
	}{
		{"nil key", security.VerifierConfig{Issuer: "erp-auth", Audience: "erp-api"}, security.ErrInvalidPublicKey},
		{"empty issuer", security.VerifierConfig{PublicKey: &key.PublicKey, Audience: "erp-api"}, security.ErrInvalidConfig},
		{"empty audience", security.VerifierConfig{PublicKey: &key.PublicKey, Issuer: "erp-auth"}, security.ErrInvalidConfig},
		{"padded issuer", security.VerifierConfig{PublicKey: &key.PublicKey, Issuer: " erp-auth", Audience: "erp-api"}, security.ErrInvalidConfig},
		{"padded audience", security.VerifierConfig{PublicKey: &key.PublicKey, Issuer: "erp-auth", Audience: "erp-api "}, security.ErrInvalidConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := security.NewVerifier(tc.cfg); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

// Run with -race: one Verifier is shared by all requests.
func TestVerifierConcurrentUse(t *testing.T) {
	key := testtoken.Key(t)
	v := newVerifier(t, key, testtoken.Audience)
	raw := testtoken.Sign(t, key, testtoken.Claims())
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Verify(raw); err != nil {
				t.Errorf("verify: %v", err)
			}
		}()
	}
	wg.Wait()
}
