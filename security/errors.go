package security

import "errors"

// Sentinel errors. Compare with errors.Is: returned errors may wrap these
// with extra detail meant for logs, never for HTTP responses.
var (
	// ErrInvalidToken means the token failed any check other than expiry.
	ErrInvalidToken = errors.New("invalid access token")
	// ErrExpiredToken means the token is otherwise valid but has expired.
	ErrExpiredToken = errors.New("token has expired")

	// ErrMissingAuthorization means no (or an empty) Authorization header.
	ErrMissingAuthorization = errors.New("authorization header is required")
	// ErrMalformedAuthorization means the header is not exactly one "Bearer <token>".
	ErrMalformedAuthorization = errors.New("authorization header must be in Bearer {token} format")
	// ErrMissingToken means the Bearer scheme was given without a token.
	ErrMissingToken = errors.New("token is missing")

	// ErrForbidden means the caller is authenticated but lacks permission,
	// or the operation has no permission policy (deny by default).
	ErrForbidden = errors.New("permission denied")

	// ErrInvalidPublicKey means the configured public key is unusable.
	ErrInvalidPublicKey = errors.New("invalid JWT public key")
	// ErrInvalidConfig means a Verifier or adapter was configured incorrectly.
	ErrInvalidConfig = errors.New("invalid security configuration")
)
