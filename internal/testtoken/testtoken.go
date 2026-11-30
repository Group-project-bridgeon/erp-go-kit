// Package testtoken builds RSA keys and signed tokens for tests only.
package testtoken

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	Issuer   = "erp-auth"
	Audience = "erp-api"
	UserID   = "e28b7175-11a0-4ef7-af75-6b3b868a8838"
)

// Key generates a fresh 2048-bit test key.
func Key(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key
}

// Claims returns a valid user-token claim set.
func Claims() jwt.MapClaims {
	now := time.Now().Unix()
	return jwt.MapClaims{
		"user_id": UserID, "sub": UserID, "email": "fixture@example.invalid",
		"token_version": 0, "permissions": []string{"catalog.products:read"},
		"iss": Issuer, "aud": []string{Audience}, "iat": now, "nbf": now, "exp": now + 900,
	}
}

// Expired returns otherwise-valid claims that expired one second ago.
func Expired() jwt.MapClaims {
	c := Claims()
	c["iat"] = time.Now().Unix() - 600
	c["nbf"] = c["iat"]
	c["exp"] = time.Now().Unix() - 1
	return c
}

// Sign signs claims with RS256.
func Sign(t testing.TB, key *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	raw, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return raw
}
