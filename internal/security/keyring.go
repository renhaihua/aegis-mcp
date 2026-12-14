package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"

	"golang.org/x/crypto/hkdf"
)

// EncryptedPrefix marks a value encrypted by the keyring. Legacy plaintext
// values (no prefix) are still readable during one-shot startup migration.
const EncryptedPrefix = "enc:v1:"

// HKDF domain-separation labels. Each derived key is independent, so a JWT
// signing key can never be reused to decrypt database credentials.
const (
	InfoJWT      = "aegis-mcp:jwt-signing:v1"
	InfoDBEnc    = "aegis-mcp:db-secret-enc:v1"
	InfoSSOState = "aegis-mcp:sso-state:v1"
)

// KeyRing holds the external master key and an optional previous key used for
// smooth rotation. The master key is NEVER persisted in the business DB.
type KeyRing struct {
	master   []byte
	previous []byte
}

// NewKeyRing validates key lengths and constructs a keyring.
func NewKeyRing(master, previous []byte) (*KeyRing, error) {
	if len(master) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(master))
	}
	if len(previous) != 0 && len(previous) != 32 {
		return nil, fmt.Errorf("previous master key must be 32 bytes, got %d", len(previous))
	}
	return &KeyRing{master: master, previous: previous}, nil
}

func decodeKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty key")
	}
	// Hex (64 chars) takes priority; otherwise base64.
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil {
		return b, nil
	}
	return nil, fmt.Errorf("key must be base64 or hex encoded 32 bytes")
}

// LoadKeyRingFromEnv resolves the master key in this order:
//  1. AEGIS_MASTER_KEY (base64 or hex, 32 bytes)
//  2. AEGIS_MASTER_KEY_FILE (file content, must be mode 0600)
//  3. ephemeral random key (DEV/TEST ONLY) — logged loudly; persisted secrets
//     will not survive a restart and production config validation must reject it.
func LoadKeyRingFromEnv() (*KeyRing, error) {
	if raw := os.Getenv("AEGIS_MASTER_KEY"); raw != "" {
		key, err := decodeKey(raw)
		if err != nil {
			return nil, fmt.Errorf("AEGIS_MASTER_KEY: %w", err)
		}
		kr, err := NewKeyRing(key, nil)
		if err != nil {
			return nil, err
		}
		if prevRaw := os.Getenv("AEGIS_MASTER_KEY_PREVIOUS"); prevRaw != "" {
			prev, err := decodeKey(prevRaw)
			if err != nil {
				return nil, fmt.Errorf("AEGIS_MASTER_KEY_PREVIOUS: %w", err)
			}
			kr.previous = prev
		}
		return kr, nil
	}

	if path := os.Getenv("AEGIS_MASTER_KEY_FILE"); path != "" {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("stat master key file: %w", err)
		}
		if info.Mode().Perm() != 0600 {
			return nil, fmt.Errorf("master key file %s must be mode 0600, got %o", path, info.Mode().Perm())
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read master key file: %w", err)
		}
		key, err := decodeKey(string(content))
		if err != nil {
			return nil, fmt.Errorf("master key file: %w", err)
		}
		return NewKeyRing(key, nil)
	}

	ephemeral := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, ephemeral); err != nil {
		return nil, fmt.Errorf("generate ephemeral master key: %w", err)
	}
	log.Printf("[SECURITY WARNING] AEGIS_MASTER_KEY / AEGIS_MASTER_KEY_FILE not set: using an EPHEMERAL master key. Persisted secrets will NOT decrypt after restart. Set an external master key before production use.")
	return NewKeyRing(ephemeral, nil)
}

var (
	defaultKeyRingOnce sync.Once
	defaultKeyRing     *KeyRing
	defaultKeyRingErr  error
)

// DefaultKeyRing returns the process-wide keyring (resolved once).
func DefaultKeyRing() (*KeyRing, error) {
	defaultKeyRingOnce.Do(func() {
		defaultKeyRing, defaultKeyRingErr = LoadKeyRingFromEnv()
	})
	return defaultKeyRing, defaultKeyRingErr
}

func (k *KeyRing) derive(info string) []byte {
	out := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, k.master, nil, []byte(info)), out); err != nil {
		panic("hkdf: " + err.Error()) // sha256.New + fixed 32-byte output cannot fail
	}
	return out
}

// JWTKey returns the domain-separated JWT signing key.
func (k *KeyRing) JWTKey() []byte { return k.derive(InfoJWT) }

// SSOStateKey returns the domain-separated SSO state HMAC key.
func (k *KeyRing) SSOStateKey() []byte { return k.derive(InfoSSOState) }

// EncryptSecret encrypts a plaintext value with the DB-secret key and tags it
// with the version prefix. Empty and already-encrypted values are untouched.
func (k *KeyRing) EncryptSecret(plaintext string) (string, error) {
	if plaintext == "" || strings.HasPrefix(plaintext, EncryptedPrefix) {
		return plaintext, nil
	}
	enc, err := EncryptAESGCM(string(k.derive(InfoDBEnc)), plaintext)
	if err != nil {
		return "", err
	}
	return EncryptedPrefix + enc, nil
}

// DecryptSecret decrypts a version-tagged value. Untagged values pass through
// unchanged so legacy rows remain readable until the startup migration rewrites
// them. Rotation is supported via AEGIS_MASTER_KEY_PREVIOUS.
func (k *KeyRing) DecryptSecret(value string) (string, error) {
	if !strings.HasPrefix(value, EncryptedPrefix) {
		return value, nil
	}
	raw := strings.TrimPrefix(value, EncryptedPrefix)
	plain, err := DecryptAESGCM(string(k.derive(InfoDBEnc)), raw)
	if err == nil || len(k.previous) == 0 {
		return plain, err
	}
	out := make([]byte, 32)
	if _, e := io.ReadFull(hkdf.New(sha256.New, k.previous, nil, []byte(InfoDBEnc)), out); e != nil {
		return "", err
	}
	return DecryptAESGCM(string(out), raw)
}
