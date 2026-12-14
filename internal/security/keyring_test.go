package security

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func testKey(seed byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}

func TestKeyRingEncryptionAndRotation(t *testing.T) {
	master := testKey(1)
	kr, err := NewKeyRing(master, nil)
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}

	plain := "jwt-secret-value-12345"
	enc, err := kr.EncryptSecret(plain)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !strings.HasPrefix(enc, EncryptedPrefix) {
		t.Fatalf("missing version prefix: %q", enc)
	}
	if bytes.Contains([]byte(enc), []byte(plain)) {
		t.Fatal("plaintext leaked into ciphertext")
	}
	dec, err := kr.DecryptSecret(enc)
	if err != nil || dec != plain {
		t.Fatalf("round trip: got %q, err %v", dec, err)
	}

	// Encryption is idempotent (no double-encryption).
	enc2, err := kr.EncryptSecret(enc)
	if err != nil || enc2 != enc {
		t.Fatalf("re-encryption changed value: %q, err %v", enc2, err)
	}

	// Legacy plaintext passes through unchanged until migration.
	legacy, err := kr.DecryptSecret("legacy-plaintext")
	if err != nil || legacy != "legacy-plaintext" {
		t.Fatalf("legacy passthrough: %q, %v", legacy, err)
	}

	// Wrong key cannot decrypt.
	other, _ := NewKeyRing(testKey(2), nil)
	if _, err := other.DecryptSecret(enc); err == nil {
		t.Fatal("wrong key decrypted the secret")
	}

	// Rotation: previous key decrypts old ciphertext.
	rotated, err := NewKeyRing(testKey(3), master)
	if err != nil {
		t.Fatalf("rotated keyring: %v", err)
	}
	if got, err := rotated.DecryptSecret(enc); err != nil || got != plain {
		t.Fatalf("rotation decrypt: %q, %v", got, err)
	}
	fresh, err := rotated.EncryptSecret(plain)
	if err != nil || !strings.HasPrefix(fresh, EncryptedPrefix) {
		t.Fatalf("post-rotation encrypt: %q, %v", fresh, err)
	}
	if _, err := kr.DecryptSecret(fresh); err == nil {
		t.Fatal("old key decrypted post-rotation ciphertext")
	}
}

func TestKeyRingDomainSeparation(t *testing.T) {
	kr, _ := NewKeyRing(testKey(9), nil)
	jwt := kr.JWTKey()
	sso := kr.SSOStateKey()
	dbKey := kr.derive(InfoDBEnc)
	if bytes.Equal(jwt, sso) || bytes.Equal(jwt, dbKey) || bytes.Equal(sso, dbKey) {
		t.Fatal("derived keys are not domain-separated")
	}
	// Derived keys are 32 bytes and distinct from the master key.
	if len(jwt) != 32 || bytes.Equal(jwt, testKey(9)) {
		t.Fatal("invalid JWT key derivation")
	}
}

func TestDecodeKeyAcceptsHexAndBase64(t *testing.T) {
	k := testKey(7)
	hexKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	got, err := decodeKey(hexKey)
	if err != nil || len(got) != 32 {
		t.Fatalf("hex decode: %x, %v", got, err)
	}
	b64 := base64.StdEncoding.EncodeToString(k)
	got, err = decodeKey(b64)
	if err != nil || !bytes.Equal(got, k) {
		t.Fatalf("base64 decode: %x, %v", got, err)
	}
	if _, err := decodeKey("not-a-key"); err == nil {
		t.Fatal("invalid key accepted")
	}
}
