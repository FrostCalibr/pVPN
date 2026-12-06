package vpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/YourDoritos/pvpn/internal/config"
)

func makeTestCA(t *testing.T, cn string, notBefore, notAfter time.Time, isCA bool) (string, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return string(pemBytes), cert, priv
}

func TestLocalAgentCA_EmbeddedMetadataAndExpiryMonitoring(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(config.SetDirsForTest(dir, dir))

	// Before warning window (e.g. 2026-06-01): valid, no warning.
	early := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	st, err := LoadLocalAgentTrustBundle(early)
	if err != nil {
		t.Fatalf("LoadLocalAgentTrustBundle(2026-06-01) error: %v", err)
	}
	if st.ExpiresSoon || st.Warning != "" {
		t.Fatalf("unexpected expiry warning in 2026-06: %+v", st)
	}
	wantExpiry := time.Date(2027, 2, 15, 14, 38, 0, 0, time.UTC)
	if !st.LatestNotAfter.Equal(wantExpiry) {
		t.Fatalf("embedded CA NotAfter = %v, want %v", st.LatestNotAfter, wantExpiry)
	}

	// Within 90-day warning window (e.g. 2026-12-07): valid, warns.
	warnTime := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	stWarn, err := LoadLocalAgentTrustBundle(warnTime)
	if err != nil {
		t.Fatalf("LoadLocalAgentTrustBundle(2026-12-07) error: %v", err)
	}
	if !stWarn.ExpiresSoon || !strings.Contains(stWarn.Warning, "expires in") {
		t.Fatalf("expected expiry warning within 90d window, got %+v", stWarn)
	}

	// After expiry (2027-02-16): must fail closed with clear diagnostic.
	after := time.Date(2027, 2, 16, 0, 0, 0, 0, time.UTC)
	if _, err := LoadLocalAgentTrustBundle(after); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected explicit expiry failure after 2027-02-15, got %v", err)
	}
}

func TestLocalAgentCA_RotationBundleValidationAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(config.SetDirsForTest(dir, dir))
	caPath := config.LocalAgentCAFile()

	now := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC) // embedded CA is expired here
	validPEM, _, _ := makeTestCA(t, "ProtonVPN Rotated Root CA", now.Add(-time.Hour), now.Add(365*24*time.Hour), true)

	// Valid 0644 rotation bundle succeeds even when embedded CA is expired.
	if err := os.WriteFile(caPath, []byte(validPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := LoadLocalAgentTrustBundle(now)
	if err != nil {
		t.Fatalf("expected valid rotation bundle to succeed: %v", err)
	}
	if st.CertCount != 1 || st.ExpiresSoon {
		t.Fatalf("unexpected trust bundle status: %+v", st)
	}

	// Group/world-writable rotation bundle must be rejected.
	if err := os.Chmod(caPath, 0o664); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLocalAgentTrustBundle(now); err == nil {
		t.Fatal("expected writable rotation CA bundle (0664) to be rejected")
	}

	// Non-CA certificate in rotation bundle must fail closed (no fallback).
	nonCA, _, _ := makeTestCA(t, "Not a CA", now.Add(-time.Hour), now.Add(365*24*time.Hour), false)
	_ = os.Chmod(caPath, 0o600)
	if err := os.WriteFile(caPath, []byte(nonCA), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLocalAgentTrustBundle(now); err == nil {
		t.Fatal("expected non-CA rotation bundle to fail closed")
	}

	// Corrupted/empty rotation bundle must fail closed even when embedded CA is valid.
	if err := os.WriteFile(caPath, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLocalAgentTrustBundle(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("expected corrupted rotation bundle to fail closed without falling back to embedded CA")
	}
}

func TestLocalAgentCA_RejectsUntrustedAndMismatchedServerCerts(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(config.SetDirsForTest(dir, dir))

	now := time.Now()
	caPEM, caCert, caPriv := makeTestCA(t, "Test Proton LA CA", now.Add(-time.Hour), now.Add(365*24*time.Hour), true)
	if err := os.WriteFile(config.LocalAgentCAFile(), []byte(caPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadLocalAgentTrustBundle(now)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(st.PEM)) {
		t.Fatal("failed to load validated PEM into CertPool")
	}

	// Issue a server cert signed by caCert for "ch-1.protonvpn.net".
	srvPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ch-1.protonvpn.net"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"ch-1.protonvpn.net"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvPriv}

	// Rogue self-signed cert.
	roguePEM, _, roguePriv := makeTestCA(t, "ch-1.protonvpn.net", now.Add(-time.Hour), now.Add(24*time.Hour), false)
	block, _ := pem.Decode([]byte(roguePEM))
	rogueCert := tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: roguePriv}

	dialCheck := func(serverCert tls.Certificate, serverName string) error {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{serverCert}})
		if err != nil {
			return err
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err == nil {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}
		}()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", ln.Addr().String(), &tls.Config{
			RootCAs:    pool,
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		})
		if err == nil {
			_ = conn.Close()
		}
		return err
	}

	if err := dialCheck(srvCert, "ch-1.protonvpn.net"); err != nil {
		t.Fatalf("expected valid CA-signed server cert to pass: %v", err)
	}
	if err := dialCheck(srvCert, "evil.protonvpn.net"); err == nil {
		t.Fatal("expected mismatched ServerName to fail TLS verification")
	}
	if err := dialCheck(rogueCert, "ch-1.protonvpn.net"); err == nil {
		t.Fatal("expected rogue/untrusted cert to fail TLS verification")
	}
	_ = filepath.Join(dir, "unused")
}
