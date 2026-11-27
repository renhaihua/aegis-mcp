package security

import "testing"

func TestAESGCMRoundTripAndTamper(t *testing.T) {
	secret := "aegis-master-secret-2026"
	plain := `{"Authorization":"Bearer super-secret-upstream-token"}`

	enc, err := EncryptAESGCM(secret, plain)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if enc == plain || enc == "" {
		t.Fatalf("expected encrypted ciphertext, got %q", enc)
	}

	dec, err := DecryptAESGCM(secret, enc)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if dec != plain {
		t.Fatalf("expected %q, got %q", plain, dec)
	}

	if _, err := DecryptAESGCM("wrong-secret", enc); err == nil {
		t.Fatal("expected decryption failure with wrong secret")
	}
}
