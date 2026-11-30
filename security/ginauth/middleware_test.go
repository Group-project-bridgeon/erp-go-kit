package ginauth_test

import (
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/Group-project-bridgeon/erp-go-kit/internal/testtoken"
	"github.com/Group-project-bridgeon/erp-go-kit/security"
	"github.com/Group-project-bridgeon/erp-go-kit/security/ginauth"
)

func init() { gin.SetMode(gin.TestMode) }

type fixture struct {
	router *gin.Engine
	sign   func(perms []string) string
	key    *rsa.PrivateKey
	called *bool
	logs   *bytes.Buffer
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	key := testtoken.Key(t)
	v, err := security.NewVerifier(security.VerifierConfig{PublicKey: &key.PublicKey, Issuer: testtoken.Issuer, Audience: testtoken.Audience})
	if err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	mw, err := ginauth.New(ginauth.Config{
		Verifier:     v,
		Policy:       map[string][]string{"GET /items/:id": {"catalog.products:read"}, "POST /items": {"catalog.products:create", "catalog.products:read"}},
		PublicRoutes: []string{"GET /health", "GET /ready"},
		Logger:       slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	r := gin.New()
	r.Use(mw)
	handler := func(c *gin.Context) {
		called = true
		gc, ok1 := ginauth.Claims(c)
		rc, ok2 := security.ClaimsFromContext(c.Request.Context())
		if !ok1 || !ok2 || gc != rc || gc.UserID.String() != testtoken.UserID {
			t.Error("verified claims missing from gin or request context")
		}
		c.Status(http.StatusNoContent)
	}
	r.GET("/items/:id", handler)
	r.POST("/items", handler)
	r.GET("/unlisted", handler)
	r.GET("/health", func(c *gin.Context) { called = true; c.Status(http.StatusNoContent) })
	r.GET("/ready", func(c *gin.Context) { called = true; c.Status(http.StatusNoContent) })
	r.POST("/health", handler)
	sign := func(perms []string) string {
		c := testtoken.Claims()
		c["permissions"] = perms
		return testtoken.Sign(t, key, c)
	}
	return fixture{router: r, sign: sign, key: key, called: &called, logs: logs}
}

// Ported from Catalog's TestMiddleware, plus 403/public-route/policy cases.
func TestMiddleware(t *testing.T) {
	f := newFixture(t)
	valid := f.sign([]string{"catalog.products:read"})
	expired := f.signClaims(t, testtoken.Expired())
	expiredWrongKey := testtoken.Sign(t, testtoken.Key(t), testtoken.Expired())
	machine := testtoken.Claims()
	machine["token_kind"] = "machine"

	for _, tc := range []struct {
		name    string
		method  string
		path    string
		headers []string
		code    int
		message string
	}{
		{"missing", "GET", "/items/1", nil, 401, "authorization header is required"},
		{"empty", "GET", "/items/1", []string{""}, 401, "authorization header is required"},
		{"scheme", "GET", "/items/1", []string{"Basic " + valid}, 401, "authorization header must be in Bearer {token} format"},
		{"no token", "GET", "/items/1", []string{"Bearer"}, 401, "authorization header must be in Bearer {token} format"},
		{"extra", "GET", "/items/1", []string{"Bearer " + valid + " extra"}, 401, "authorization header must be in Bearer {token} format"},
		{"duplicate", "GET", "/items/1", []string{"Bearer " + valid, "Bearer " + valid}, 401, "authorization header must be in Bearer {token} format"},
		{"expired token", "GET", "/items/1", []string{"Bearer " + expired}, 401, "token has expired"},
		{"expired with wrong key is invalid", "GET", "/items/1", []string{"Bearer " + expiredWrongKey}, 401, "invalid or malformed token"},
		{"machine token", "GET", "/items/1", []string{"Bearer " + f.signClaims(t, machine)}, 401, "invalid or malformed token"},
		{"invalid token", "GET", "/items/1", []string{"Bearer invalid.token.payload"}, 401, "invalid or malformed token"},
		{"valid", "GET", "/items/1", []string{"Bearer " + valid}, 204, ""},
		{"case insensitive scheme", "GET", "/items/1", []string{"bearer " + valid}, 204, ""},
		{"all-of policy satisfied", "POST", "/items", []string{"Bearer " + f.sign([]string{"catalog.products:read", "catalog.products:create"})}, 204, ""},
		{"all-of policy one missing", "POST", "/items", []string{"Bearer " + valid}, 403, "permission denied"},
		{"missing permission", "GET", "/items/1", []string{"Bearer " + f.sign([]string{"catalog.products:create"})}, 403, "permission denied"},
		{"empty permissions", "GET", "/items/1", []string{"Bearer " + f.sign([]string{})}, 403, "permission denied"},
		{"wildcard", "GET", "/items/1", []string{"Bearer " + f.sign([]string{"catalog.products:*"})}, 403, "permission denied"},
		{"admin", "GET", "/items/1", []string{"Bearer " + f.sign([]string{"admin:all"})}, 403, "permission denied"},
		{"case sensitive grant", "GET", "/items/1", []string{"Bearer " + f.sign([]string{"catalog.products:Read"})}, 403, "permission denied"},
		{"route without policy is denied", "GET", "/unlisted", []string{"Bearer " + valid}, 403, "permission denied"},
		{"unknown route needs a token", "GET", "/nope", nil, 401, "authorization header is required"},
		{"public GET /health", "GET", "/health", nil, 204, ""},
		{"public GET /ready", "GET", "/ready", nil, 204, ""},
		{"POST /health is not public", "POST", "/health", nil, 401, "authorization header is required"},
		{"policy uses route template not raw URL", "GET", "/items/../unlisted", []string{"Bearer " + valid}, 403, "permission denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*f.called = false
			req := httptest.NewRequest(tc.method, tc.path, nil)
			for _, h := range tc.headers {
				req.Header.Add("Authorization", h)
			}
			w := httptest.NewRecorder()
			f.router.ServeHTTP(w, req)
			if w.Code != tc.code || *f.called != (tc.code == 204) {
				t.Fatalf("status=%d handler=%v body=%s", w.Code, *f.called, w.Body)
			}
			if tc.code == 401 && w.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("WWW-Authenticate = %q", w.Header().Get("WWW-Authenticate"))
			}
			if tc.code == 403 && w.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("403 must not challenge, got %q", w.Header().Get("WWW-Authenticate"))
			}
			if tc.message != "" {
				var body map[string]string
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode body %q: %v", w.Body, err)
				}
				if body["error"] != tc.message || len(body) != 1 {
					t.Errorf("body = %v, want error %q", body, tc.message)
				}
			}
		})
	}
}

// Logs carry the reason; responses never do, and tokens are never logged.
func TestRejectionLogging(t *testing.T) {
	f := newFixture(t)
	token := f.sign([]string{"catalog.products:create"})
	for _, h := range []string{"Bearer " + token, "Bearer invalid.token.payload"} {
		req := httptest.NewRequest("GET", "/items/1", nil)
		req.Header.Set("Authorization", h)
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, req)
		if strings.Contains(w.Body.String(), "missing") || strings.Contains(w.Body.String(), "segment") {
			t.Errorf("internal detail leaked in response: %s", w.Body)
		}
	}
	logs := f.logs.String()
	if !strings.Contains(logs, `"msg":"permission denied"`) || !strings.Contains(logs, `"msg":"access token rejected"`) {
		t.Fatalf("expected debug rejection logs, got %s", logs)
	}
	if strings.Contains(logs, token) {
		t.Fatal("token value written to logs")
	}
}

func TestNewConfigErrors(t *testing.T) {
	key := testtoken.Key(t)
	v, err := security.NewVerifier(security.VerifierConfig{PublicKey: &key.PublicKey, Issuer: testtoken.Issuer, Audience: testtoken.Audience})
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []ginauth.Config{
		{Policy: map[string][]string{}},
		{Verifier: v},
	} {
		if mw, err := ginauth.New(cfg); mw != nil || !errors.Is(err, security.ErrInvalidConfig) {
			t.Fatalf("config %+v: got (%v, %v)", cfg, mw != nil, err)
		}
	}
	if mw, err := ginauth.New(ginauth.Config{Verifier: v, Policy: map[string][]string{}}); mw == nil || err != nil {
		t.Fatalf("minimal valid config rejected: %v", err)
	}
}

// Changing the caller's policy map after New must not change enforcement.
func TestPolicyIsCopied(t *testing.T) {
	key := testtoken.Key(t)
	v, err := security.NewVerifier(security.VerifierConfig{PublicKey: &key.PublicKey, Issuer: testtoken.Issuer, Audience: testtoken.Audience})
	if err != nil {
		t.Fatal(err)
	}
	policy := map[string][]string{"GET /x": {"catalog.products:read"}}
	mw, err := ginauth.New(ginauth.Config{Verifier: v, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	policy["GET /x"][0] = "catalog.products:create"
	r := gin.New()
	r.Use(mw)
	r.GET("/x", func(c *gin.Context) { c.Status(204) })
	req := httptest.NewRequest("GET", "/x", nil)
	req.Header.Set("Authorization", "Bearer "+testtoken.Sign(t, key, testtoken.Claims()))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatalf("status = %d; policy mutation leaked into middleware", w.Code)
	}
}

func TestClaimsWithoutMiddleware(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	if _, ok := ginauth.Claims(c); ok {
		t.Fatal("claims reported without middleware")
	}
}

func (f fixture) signClaims(t *testing.T, c map[string]any) string {
	t.Helper()
	return testtoken.Sign(t, f.key, c)
}
