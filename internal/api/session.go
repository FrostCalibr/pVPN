package api

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/YourDoritos/pvpn/internal/config"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/nacl/secretbox"
)

const (
	// Legacy Argon2id parameters kept ONLY for one-time migration of existing
	// machine-id-encrypted session.enc files.
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32

	sessionKeySize = 32
	nonceSize      = 24
)

// SessionStore handles encrypted persistence of session tokens using a
// root-only 256-bit random key stored alongside the session file.
type SessionStore struct {
	path    string
	keyPath string
	key     [sessionKeySize]byte
}

func keyPathForSession(sessionPath string) string {
	if filepath.Base(sessionPath) == "session.enc" {
		return filepath.Join(filepath.Dir(sessionPath), "session.key")
	}
	return sessionPath + ".key"
}

// NewSessionStore creates a session store at the given path, loading or
// generating a 0600 random encryption key file next to it.
func NewSessionStore(path string) (*SessionStore, error) {
	keyPath := keyPathForSession(path)
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("session key: %w", err)
	}

	store := &SessionStore{
		path:    path,
		keyPath: keyPath,
		key:     key,
	}
	return store, nil
}

// Save encrypts and persists the session to disk with mode 0600 (root-only).
func (s *SessionStore) Save(session *Session) error {
	plaintext, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("marshal session: %w", err)
	}
	defer clear(plaintext)

	// Generate random nonce
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	// Encrypt with NaCl secretbox (XSalsa20-Poly1305)
	encrypted := secretbox.Seal(nonce[:], plaintext, &nonce, &s.key)

	if err := writeRootOnlyAtomic(s.path, encrypted); err != nil {
		return fmt.Errorf("write session file: %w", err)
	}
	return nil
}

// Load decrypts and reads the session from disk.
// Returns nil, nil if the file doesn't exist (not an error — just needs login).
// If an existing session.enc was encrypted with the legacy machine-id key,
// it is transparently migrated to the root-only key and re-saved as 0600.
func (s *SessionStore) Load() (*Session, error) {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read session file: %w", err)
	}

	if len(data) < nonceSize {
		return nil, fmt.Errorf("session file too short")
	}

	// Tighten permissions if a pre-upgrade file was group/world-readable.
	config.FixRootOnlyOwnership(s.path)

	var nonce [nonceSize]byte
	copy(nonce[:], data[:nonceSize])
	ciphertext := data[nonceSize:]

	// Decrypt with current root-only random key.
	if plaintext, ok := secretbox.Open(nil, ciphertext, &nonce, &s.key); ok {
		defer clear(plaintext)
		var session Session
		if err := json.Unmarshal(plaintext, &session); err != nil {
			return nil, fmt.Errorf("unmarshal session: %w", err)
		}
		return &session, nil
	}

	// One-time legacy migration fallback from /etc/machine-id KDF.
	legacyKey, err := deriveLegacyMachineIDKey()
	if err == nil {
		defer clear(legacyKey[:])
		if plaintext, ok := secretbox.Open(nil, ciphertext, &nonce, &legacyKey); ok {
			defer clear(plaintext)
			var session Session
			if err := json.Unmarshal(plaintext, &session); err != nil {
				return nil, fmt.Errorf("unmarshal legacy session: %w", err)
			}
			if saveErr := s.Save(&session); saveErr != nil {
				return nil, fmt.Errorf("migrate session to root-only key: %w", saveErr)
			}
			return &session, nil
		}
	}

	return nil, fmt.Errorf("decryption failed (session key mismatch or file corrupted)")
}

// Delete removes the session file.
func (s *SessionStore) Delete() error {
	err := os.Remove(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Exists returns true if a session file exists.
func (s *SessionStore) Exists() bool {
	_, err := os.Stat(s.path)
	return err == nil
}

func loadOrCreateKey(keyPath string) ([sessionKeySize]byte, error) {
	var key [sessionKeySize]byte

	info, err := os.Stat(keyPath)
	if err == nil {
		if info.Mode().Perm()&0o077 != 0 {
			if os.Geteuid() == 0 {
				config.FixRootOnlyOwnership(keyPath)
			} else {
				return key, fmt.Errorf("insecure permissions %04o on %s (must be 0600)", info.Mode().Perm(), keyPath)
			}
		}
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return key, fmt.Errorf("read %s: %w", keyPath, err)
		}
		defer clear(raw)
		if len(raw) != sessionKeySize {
			return key, fmt.Errorf("invalid key length %d in %s", len(raw), keyPath)
		}
		copy(key[:], raw)
		return key, nil
	}
	if !os.IsNotExist(err) {
		return key, fmt.Errorf("stat %s: %w", keyPath, err)
	}

	if _, err := rand.Read(key[:]); err != nil {
		return key, fmt.Errorf("generate random key: %w", err)
	}
	if err := writeRootOnlyAtomic(keyPath, key[:]); err != nil {
		clear(key[:])
		return key, fmt.Errorf("write %s: %w", keyPath, err)
	}
	return key, nil
}

func writeRootOnlyAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".pvpn-secret.tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(0, 0); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	config.FixRootOnlyOwnership(path)
	return nil
}

// deriveLegacyMachineIDKey derives the pre-remediation session key from
// /etc/machine-id. Used solely to migrate existing session.enc files.
func deriveLegacyMachineIDKey() ([sessionKeySize]byte, error) {
	var key [sessionKeySize]byte
	machineID, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return key, fmt.Errorf("read /etc/machine-id: %w", err)
	}
	salt := []byte("pvpn-session-encryption-v1")
	derived := argon2.IDKey(machineID, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer clear(derived)
	copy(key[:], derived)
	return key, nil
}
