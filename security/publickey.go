package security

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

// MinRSAKeyBits is the smallest accepted RSA modulus.
const MinRSAKeyBits = 2048

// LoadRSAPublicKey reads a PEM file and parses it with ParseRSAPublicKeyPEM.
func LoadRSAPublicKey(path string) (*rsa.PublicKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: public key path is required", ErrInvalidConfig)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read JWT public key: %w", err)
	}
	key, err := ParseRSAPublicKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("parse JWT public key %q: %w", path, err)
	}
	return key, nil
}

// ParseRSAPublicKeyPEM accepts exactly one public-key PEM block (PKIX
// "PUBLIC KEY" or PKCS#1 "RSA PUBLIC KEY") and never a private key.
func ParseRSAPublicKeyPEM(data []byte) (*rsa.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 || len(block.Headers) != 0 {
		return nil, fmt.Errorf("%w: must contain a single public PEM block", ErrInvalidPublicKey)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(data)), "-----BEGIN "+block.Type+"-----") {
		return nil, fmt.Errorf("%w: unexpected content before PEM block", ErrInvalidPublicKey)
	}
	var key *rsa.PublicKey
	switch block.Type {
	case "PUBLIC KEY":
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse PKIX: %w", ErrInvalidPublicKey, err)
		}
		rsaKey, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: key is %T, want RSA", ErrInvalidPublicKey, parsed)
		}
		key = rsaKey
	case "RSA PUBLIC KEY":
		parsed, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse PKCS#1: %w", ErrInvalidPublicKey, err)
		}
		key = parsed
	default:
		return nil, fmt.Errorf("%w: unsupported PEM type %q", ErrInvalidPublicKey, block.Type)
	}
	if err := checkRSAPublicKey(key); err != nil {
		return nil, err
	}
	return key, nil
}

func checkRSAPublicKey(key *rsa.PublicKey) error {
	if key == nil || key.N == nil || key.N.BitLen() < MinRSAKeyBits || key.N.Sign() <= 0 || key.N.Bit(0) == 0 || key.E < 3 || key.E%2 == 0 {
		return fmt.Errorf("%w: must be RSA with at least %d bits", ErrInvalidPublicKey, MinRSAKeyBits)
	}
	return nil
}
