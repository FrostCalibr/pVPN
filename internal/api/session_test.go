package api

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/nacl/secretbox"
)

func legacyEncryptWithMachineID(t *testing.T, path string, session *Session) {
	t.Helper()
	mid, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		t.Skip("no /etc/machine-id available for legacy migration test")
	}
	keySlice := argon2.IDKey(mid, []byte("pvpn-session-encryption-v1"), 3, 64*1024, 4, 32)
	var key [32]byte
	copy(key[:], keySlice)

	pt, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	ct := secretbox.Seal(nonce[:], pt, &nonce, &key)
	if err := os.WriteFile(path, ct, 0o660); err != nil {
		t.Fatal(err)
	}
}

// Regression test for V-1: an unprivileged pvpn-group member (who can read
// /etc/machine-id and potentially has legacy knowledge of the KDF) must NOT
// be able to decrypt session.enc, and both session.enc and the key file must
// be restricted to mode 0600 (no group/other access).
func TestSessionStore_NotDecryptableWithMachineIDAndRestrictedPerms(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.enc")

	st, err := NewSessionStore(path)
	if err != nil {
		t.Fatalf("NewSessionStore() error: %v", err)
	}

	want := &Session{
		UID:          "uid-test",
		AccessToken:  "access-secret-token",
		RefreshToken: "refresh-secret-token",
		LoginEmail:   "user@proton.me",
	}
	if err := st.Save(want); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%s): %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("session file mode = %04o, want 0600 (no group/other access)", perm)
	}

	keyPath := filepath.Join(dir, "session.key")
	kInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("Stat(%s): %v", keyPath, err)
	}
	if perm := kInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("session key file mode = %04o, want 0600 (no group/other access)", perm)
	}

	// Simulate an unprivileged pvpn-group member who only has /etc/machine-id
	// (mode 0444) trying to decrypt a captured session.enc ciphertext.
	mid, err := os.ReadFile("/etc/machine-id")
	if err == nil {
		legacyKeySlice := argon2.IDKey(mid, []byte("pvpn-session-encryption-v1"), 3, 64*1024, 4, 32)
		var legacyKey [32]byte
		copy(legacyKey[:], legacyKeySlice)

		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var nonce [nonceSize]byte
		copy(nonce[:], data[:nonceSize])
		if _, ok := secretbox.Open(nil, data[nonceSize:], &nonce, &legacyKey); ok {
			t.Fatal("V-1 regression: session.enc decrypted using world-readable /etc/machine-id")
		}
	}

	got, err := st.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if got == nil || got.AccessToken != want.AccessToken || got.RefreshToken != want.RefreshToken {
		t.Fatalf("loaded session mismatch: got %+v, want %+v", got, want)
	}
}

func TestSessionStore_LegacyMachineIDMigration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.enc")

	want := &Session{
		UID:          "uid-legacy",
		AccessToken:  "legacy-access-secret",
		RefreshToken: "legacy-refresh-secret",
		LoginEmail:   "legacy@proton.me",
	}
	legacyEncryptWithMachineID(t, path, want)

	st, err := NewSessionStore(path)
	if err != nil {
		t.Fatalf("NewSessionStore() error: %v", err)
	}

	got, err := st.Load()
	if err != nil {
		t.Fatalf("Load() on legacy session failed: %v", err)
	}
	if got == nil || got.AccessToken != want.AccessToken || got.RefreshToken != want.RefreshToken {
		t.Fatalf("migrated session mismatch: got %+v, want %+v", got, want)
	}

	// After migration, session.enc must be mode 0600 and no longer decryptable
	// with the legacy machine-id key.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("migrated session file mode = %04o, want 0600", perm)
	}

	mid, _ := os.ReadFile("/etc/machine-id")
	legacyKeySlice := argon2.IDKey(mid, []byte("pvpn-session-encryption-v1"), 3, 64*1024, 4, 32)
	var legacyKey [32]byte
	copy(legacyKey[:], legacyKeySlice)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [nonceSize]byte
	copy(nonce[:], data[:nonceSize])
	if _, ok := secretbox.Open(nil, data[nonceSize:], &nonce, &legacyKey); ok {
		t.Fatal("migrated session.enc is still encrypted with legacy machine-id key")
	}
}

func TestSessionStore_RejectsInsecureKeyPermissionsNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root auto-tightens permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "session.enc")
	keyPath := filepath.Join(dir, "session.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSessionStore(path); err == nil {
		t.Fatal("expected NewSessionStore to reject group-readable key file (0640)")
	}
}
