package security_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Group-project-bridgeon/erp-go-kit/internal/testtoken"
	"github.com/Group-project-bridgeon/erp-go-kit/security"
)

func TestParseRSAPublicKeyPEM(t *testing.T) {
	key := testtoken.Key(t)
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pkixDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)})
	pkix := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixDER})

	for _, tc := range []struct {
		name  string
		data  []byte
		valid bool
	}{
		{"PKIX", pkix, true},
		{"PKCS1", pkcs1, true},
		{"surrounding blank lines", append(append([]byte("\n\n"), pkcs1...), '\n'), true},
		// PEM requires -----BEGIN at the start of a line; the services reject this too.
		{"indented block", append([]byte("  "), pkcs1...), false},
		{"private", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), false},
		{"weak", pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&weak.PublicKey)}), false},
		{"EC", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}), false},
		{"garbage", []byte("bad"), false},
		{"empty", nil, false},
		{"trailing", append(append([]byte{}, pkcs1...), []byte("bad")...), false},
		{"leading", append([]byte("bad\n"), pkcs1...), false},
		{"two blocks", append(append([]byte{}, pkcs1...), pkix...), false},
		{"headers", pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)}), false},
		{"corrupt DER", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := security.ParseRSAPublicKeyPEM(tc.data)
			if tc.valid && err != nil {
				t.Fatalf("want valid, got %v", err)
			}
			if !tc.valid && !errors.Is(err, security.ErrInvalidPublicKey) {
				t.Fatalf("want ErrInvalidPublicKey, got %v", err)
			}
		})
	}
}

func TestLoadRSAPublicKey(t *testing.T) {
	key := testtoken.Key(t)
	path := filepath.Join(t.TempDir(), "public.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := security.LoadRSAPublicKey(path); err != nil {
		t.Fatalf("valid file rejected: %v", err)
	}
	if _, err := security.LoadRSAPublicKey(""); !errors.Is(err, security.ErrInvalidConfig) {
		t.Fatalf("empty path: %v", err)
	}
	if _, err := security.LoadRSAPublicKey(path + "missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file should wrap os.ErrNotExist: %v", err)
	}
	if _, err := security.LoadRSAPublicKey(t.TempDir()); err == nil {
		t.Fatal("directory accepted")
	}
}
