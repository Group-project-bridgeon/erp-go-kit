// Package ginauth adapts package security to the gin router.
package ginauth

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/Group-project-bridgeon/erp-go-kit/security"
)

// Config configures the middleware.
type Config struct {
	// Verifier verifies access tokens. Required.
	Verifier *security.Verifier
	// Policy maps "METHOD /gin/route/template" (c.FullPath(), never the raw
	// URL) to the permissions that are all required. Routes missing from the
	// policy are denied with 403. Required (may be empty).
	Policy map[string][]string
	// PublicRoutes lists "METHOD /route/template" keys served without a
	// token, e.g. "GET /health".
	PublicRoutes []string
	// Logger receives debug-level rejection reasons. Optional.
	Logger *slog.Logger
}

type claimsKey struct{}

// New returns middleware that authenticates and authorizes every request:
// 401 for a missing, malformed, invalid or expired token; 403 when the
// route has no policy or a required permission is missing.
func New(cfg Config) (gin.HandlerFunc, error) {
	if cfg.Verifier == nil {
		return nil, fmt.Errorf("ginauth: %w: verifier is required", security.ErrInvalidConfig)
	}
	if cfg.Policy == nil {
		return nil, fmt.Errorf("ginauth: %w: policy is required", security.ErrInvalidConfig)
	}
	policy := make(map[string][]string, len(cfg.Policy))
	for route, perms := range cfg.Policy {
		policy[route] = append([]string(nil), perms...)
	}
	public := make(map[string]bool, len(cfg.PublicRoutes))
	for _, route := range cfg.PublicRoutes {
		public[route] = true
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	verifier := cfg.Verifier

	return func(c *gin.Context) {
		route := c.Request.Method + " " + c.FullPath()
		if public[route] {
			c.Next()
			return
		}
		ctx := c.Request.Context()
		claims, err := security.Authenticate(verifier, c.Request.Header.Values("Authorization"))
		if err != nil {
			logger.DebugContext(ctx, "access token rejected", slog.String("route", route), slog.String("reason", err.Error()))
			c.Header("WWW-Authenticate", "Bearer")
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": security.UnauthorizedMessage(err)})
			return
		}
		c.Set(claimsKey{}, claims)
		c.Request = c.Request.WithContext(security.WithClaims(ctx, claims))
		if err := security.Authorize(claims, policy[route]); err != nil {
			logger.DebugContext(ctx, "permission denied", slog.String("route", route), slog.String("user_id", claims.UserID.String()), slog.String("reason", err.Error()))
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": security.ErrForbidden.Error()})
			return
		}
		c.Next()
	}, nil
}

// Claims returns the verified claims stored by the middleware.
func Claims(c *gin.Context) (*security.Claims, bool) {
	value, exists := c.Get(claimsKey{})
	claims, ok := value.(*security.Claims)
	return claims, exists && ok && claims != nil
}
