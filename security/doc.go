// Package security verifies the user access tokens issued by the ERP
// Authentication service and checks their permissions.
//
// The package has no HTTP-router dependency. Router adapters (for example
// security/ginauth) turn its results into HTTP responses, so every service
// shares one implementation of the token contract.
//
// Contract enforced by Verifier.Verify:
//   - RS256 only; signed by the configured RSA public key (>= 2048 bits)
//   - iss and aud must match the configured issuer and audience
//   - iat, nbf and exp are required JSON numbers; iat must not be in the future
//   - exp > iat, nbf >= iat, exp > nbf and exp-iat <= MaxAccessTokenLifetime
//   - user_id is a non-nil UUID equal to sub; token_version is present and >= 0
//   - permissions is present (may be empty) and each entry is "resource:action"
//   - machine tokens (token_kind or client_id claims) are rejected
//
// The package keeps no global state and has no init side effects.
package security
