package security_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Group-project-bridgeon/erp-go-kit/internal/testtoken"
	"github.com/Group-project-bridgeon/erp-go-kit/security"
)

func TestBearerToken(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers []string
		token   string
		want    error
	}{
		{"valid", []string{"Bearer abc"}, "abc", nil},
		{"case insensitive", []string{"bEaReR abc"}, "abc", nil},
		{"surrounding spaces", []string{"  Bearer   abc  "}, "abc", nil},
		{"missing", nil, "", security.ErrMissingAuthorization},
		{"empty", []string{""}, "", security.ErrMissingAuthorization},
		{"blank", []string{"   "}, "", security.ErrMissingAuthorization},
		{"duplicate", []string{"Bearer a", "Bearer a"}, "", security.ErrMalformedAuthorization},
		{"basic", []string{"Basic abc"}, "", security.ErrMalformedAuthorization},
		{"scheme only", []string{"Bearer"}, "", security.ErrMalformedAuthorization},
		{"extra part", []string{"Bearer a b"}, "", security.ErrMalformedAuthorization},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := security.BearerToken(tc.headers)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) || got != tc.token {
				t.Fatalf("got (%q, %v), want (%q, %v)", got, err, tc.token, tc.want)
			}
		})
	}
}

func TestAuthenticate(t *testing.T) {
	key := testtoken.Key(t)
	v := newVerifier(t, key, testtoken.Audience)
	claims, err := security.Authenticate(v, []string{"Bearer " + testtoken.Sign(t, key, testtoken.Claims())})
	if err != nil || claims.UserID.String() != testtoken.UserID {
		t.Fatalf("got (%v, %v)", claims, err)
	}
	if _, err := security.Authenticate(v, nil); !errors.Is(err, security.ErrMissingAuthorization) {
		t.Fatalf("missing header: %v", err)
	}
	if _, err := security.Authenticate(v, []string{"Bearer " + testtoken.Sign(t, key, testtoken.Expired())}); !errors.Is(err, security.ErrExpiredToken) {
		t.Fatalf("expired: %v", err)
	}
}

func TestAuthorize(t *testing.T) {
	c := &security.Claims{Permissions: []string{"catalog.products:read", "catalog.brands:read"}}
	for _, tc := range []struct {
		name     string
		claims   *security.Claims
		required []string
		allowed  bool
	}{
		{"single", c, []string{"catalog.products:read"}, true},
		{"all of", c, []string{"catalog.products:read", "catalog.brands:read"}, true},
		{"one missing", c, []string{"catalog.products:read", "catalog.products:create"}, false},
		{"no policy denied", c, nil, false},
		{"empty policy denied", c, []string{}, false},
		{"nil claims", nil, []string{"catalog.products:read"}, false},
		{"case sensitive", &security.Claims{Permissions: []string{"catalog.products:Read"}}, []string{"catalog.products:read"}, false},
		{"no wildcard", &security.Claims{Permissions: []string{"catalog.products:*"}}, []string{"catalog.products:read"}, false},
		{"no admin shortcut", &security.Claims{Permissions: []string{"admin:all"}}, []string{"catalog.products:read"}, false},
		{"empty grants", &security.Claims{Permissions: []string{}}, []string{"catalog.products:read"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := security.Authorize(tc.claims, tc.required)
			if tc.allowed != (err == nil) || (!tc.allowed && !errors.Is(err, security.ErrForbidden)) {
				t.Fatalf("allowed=%v, err=%v", tc.allowed, err)
			}
		})
	}
}

// Client messages are fixed strings; wrapped detail never leaks.
func TestUnauthorizedMessage(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{security.ErrMissingAuthorization, "authorization header is required"},
		{security.ErrMalformedAuthorization, "authorization header must be in Bearer {token} format"},
		{security.ErrMissingToken, "token is missing"},
		{fmt.Errorf("authenticate: %w", security.ErrExpiredToken), "token has expired"},
		{fmt.Errorf("%w: secret internal detail", security.ErrInvalidToken), "invalid or malformed token"},
		{errors.New("anything else"), "invalid or malformed token"},
	} {
		got := security.UnauthorizedMessage(tc.err)
		if got != tc.want || strings.Contains(got, "secret") {
			t.Errorf("UnauthorizedMessage(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestClaimsContext(t *testing.T) {
	if _, ok := security.ClaimsFromContext(context.Background()); ok {
		t.Fatal("claims found in empty context")
	}
	if _, ok := security.ClaimsFromContext(security.WithClaims(context.Background(), nil)); ok {
		t.Fatal("nil claims reported as present")
	}
	want := &security.Claims{Email: "a@example.invalid"}
	got, ok := security.ClaimsFromContext(security.WithClaims(context.Background(), want))
	if !ok || got != want {
		t.Fatalf("got (%v, %v)", got, ok)
	}
	// A string key with the same text must not collide with the typed key.
	type otherKey string
	ctx := context.WithValue(context.Background(), otherKey("claims"), want)
	if _, ok := security.ClaimsFromContext(ctx); ok {
		t.Fatal("foreign key collided")
	}
}
