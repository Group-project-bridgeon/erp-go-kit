# erp-go-kit

Shared **infrastructure** code for the Fashion Wholesale ERP Go services.

> Rule: infrastructure only. No business logic (Product, Stock, PurchaseOrder,
> pricing, ...) ever goes in this module.

| Package | What it does |
|---|---|
| `security` | Verifies user access tokens issued by Authentication (RS256), checks permissions, stores claims in `context.Context`. No router dependency. |
| `security/ginauth` | gin middleware built on `security`. |

Planned: `security/fiberauth`, `logging`, `errs`, `outbox`.

## Request flow

```text
Request → Kong → service (gin)
                   └─ ginauth middleware
                        ├─ security.BearerToken     → 401 if header is missing/malformed
                        ├─ Verifier.Verify          → 401 "token has expired" / "invalid or malformed token"
                        ├─ security.Authorize       → 403 "permission denied"
                        └─ claims → gin context + request context → handler
```

## Install

The repository is public, so no `GOPRIVATE`, tokens or Docker build secrets are needed:

```sh
go get github.com/Group-project-bridgeon/erp-go-kit@v0.1.0
```

Requires Go 1.25.0 or newer (the `go` directive is kept low on purpose so
services are not forced to upgrade).

## Usage (gin)

```go
key, err := security.LoadRSAPublicKey(cfg.JWTPublicKeyPath)
if err != nil {
	return fmt.Errorf("load JWT public key: %w", err)
}
verifier, err := security.NewVerifier(security.VerifierConfig{
	PublicKey: key,
	Issuer:    cfg.JWTIssuer,   // JWT_ISSUER, e.g. erp-auth
	Audience:  cfg.JWTAudience, // JWT_AUDIENCE, e.g. erp-api
})
if err != nil {
	return fmt.Errorf("create JWT verifier: %w", err)
}
auth, err := ginauth.New(ginauth.Config{
	Verifier:     verifier,
	Policy:       map[string][]string{"GET /api/v1/products/:id": {"catalog.products:read"}},
	PublicRoutes: []string{"GET /health", "GET /ready"},
	Logger:       logger, // optional *slog.Logger; rejections are logged at debug level
})
if err != nil {
	return fmt.Errorf("create auth middleware: %w", err)
}
router.Use(auth)

// In a handler or deeper layer:
claims, ok := security.ClaimsFromContext(ctx) // or ginauth.Claims(c)
```

Policy keys are `METHOD + " " + gin route template` (`c.FullPath()`), never the
raw URL. Every listed permission is required. Routes missing from the policy
get **403** (deny by default). Only `PublicRoutes` skip authentication.

## Token contract

Checked by `Verifier.Verify`:

- RS256 only (HS256, `none`, RS512, PS256 rejected); RSA key ≥ 2048 bits
- `iss` and `aud` equal the configured issuer and audience
- `iat`, `nbf`, `exp` required JSON numbers; `iat` not in the future;
  `exp > iat`, `nbf ≥ iat`, `exp > nbf`, `exp − iat ≤ 15m`; no clock leeway
- `user_id` is a non-nil UUID equal to `sub`; `token_version` present and ≥ 0
- `permissions` present (an empty list is valid and leads to 403); each
  entry is `resource:action` — exact, case-sensitive, no wildcards
- machine tokens (`token_kind` or `client_id` claim) rejected

Errors: compare with `errors.Is` against `security.ErrExpiredToken` (expiry
was the only problem) or `security.ErrInvalidToken` (anything else). Wrapped
detail is for logs; `security.UnauthorizedMessage` gives the fixed client text.

Machine (service-to-service) tokens are **not** handled here yet; services
keep their own machine verifiers and can reuse `security.LoadRSAPublicKey`.

## Versioning

Semantic versioning, tags `vMAJOR.MINOR.PATCH`:

- **patch** (`v0.1.1`) — bug fix, no API change
- **minor** (`v0.2.0`) — new feature, backwards compatible
- **major** (`v1.0.0` → `v2.0.0`) — breaking change; v2+ also changes the import path (`/v2`)

While on `v0.x` the API may still change in minor versions. Released tags are
cached forever by the Go module proxy: never move or delete a tag, release a new
version instead.

## Development

```sh
go vet ./...
go test -race ./...
```

Changes go through a pull request into `development`; never push to `main`.
