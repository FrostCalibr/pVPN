package stealth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

func makeSelfSignedCert(t *testing.T, cn string, dnsNames []string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func startMockStealthServer(t *testing.T, cert tls.Certificate, minVer, maxVer uint16) (string, int, func()) {
	t.Helper()
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				fr := NewFrameReader(nc)
				fw := NewFrameWriter(nc)
				buf := make([]byte, 2048)
				for {
					n, err := fr.ReadPacket(buf)
					if err != nil {
						return
					}
					if err := fw.WritePacket(buf[:n]); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

// Regression test for R-1: a transient TCP/TLS failure must NOT permanently
// latch b.closed = true.
func TestTLSBind_TransientErrorDoesNotLatchClosed(t *testing.T) {
	// Reserve an ephemeral port, then close it so the first dial fails transiently.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	_ = ln.Close()

	b := NewTLSBind("127.0.0.1", port, "accounts.google.com")
	if _, _, err := b.Open(0); err != nil {
		t.Fatalf("Open: %v", err)
	}
	ep, err := b.ParseEndpoint(fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}

	pkt := []byte{1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	err = b.Send([][]byte{pkt}, ep)
	if err == nil {
		t.Fatal("expected initial Send to fail when server is down")
	}
	if errors.Is(err, net.ErrClosed) {
		t.Fatalf("R-1 regression: transient dial error returned net.ErrClosed: %v", err)
	}

	// Bring up the server on the same port and retry Send on the same TLSBind.
	cert := makeSelfSignedCert(t, "proton-stealth", []string{"unrelated.example"})
	tln, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Skipf("could not rebind ephemeral port %d: %v", port, err)
	}
	defer tln.Close()
	go func() {
		for {
			c, err := tln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				buf := make([]byte, 2048)
				_, _ = nc.Read(buf)
			}(c)
		}
	}()

	if err := b.Send([][]byte{pkt}, ep); err != nil {
		t.Fatalf("R-1 regression: Send failed permanently after transient error: %v", err)
	}
	_ = b.Close()
}

// Regression test for V-5: concurrent Send, Receive, and Close must not panic
// or trigger data races.
func TestTLSBind_ConcurrentSendReceiveCloseNoPanic(t *testing.T) {
	cert := makeSelfSignedCert(t, "proton-stealth", []string{"unrelated.example"})
	host, port, stop := startMockStealthServer(t, cert, tls.VersionTLS12, tls.VersionTLS13)
	defer stop()

	for iter := 0; iter < 15; iter++ {
		b := NewTLSBind(host, port, "cloudflare.com")
		recvFns, _, err := b.Open(0)
		if err != nil {
			t.Fatal(err)
		}
		ep, err := b.ParseEndpoint(fmt.Sprintf("%s:%d", host, port))
		if err != nil {
			t.Fatal(err)
		}

		pkt := make([]byte, 64)
		pkt[0] = 1
		var wg sync.WaitGroup
		stopCh := make(chan struct{})

		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stopCh:
						return
					default:
						_ = b.Send([][]byte{pkt}, ep)
					}
				}
			}()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			bufs := [][]byte{make([]byte, 2048)}
			sizes := []int{0}
			eps := []conn.Endpoint{nil}
			for {
				select {
				case <-stopCh:
					return
				default:
					_, err := recvFns[0](bufs, sizes, eps)
					if errors.Is(err, net.ErrClosed) {
						return
					}
				}
			}
		}()

		time.Sleep(15 * time.Millisecond)
		close(stopCh)
		_ = b.Close()
		_ = b.Close() // idempotent close
		wg.Wait()
	}
}

func makeCASignedCert(t *testing.T, cn string, dnsNames []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	srvPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvPriv,
	}, pool
}

// V-4 tests: verify Stealth decoy-SNI trust model, TLS min-version enforcement,
// and strict rejection of invalid/mismatched/MITM certificates when RootCAs is configured.
func TestTLSBind_StealthTrustModelAndStrictCertChecks(t *testing.T) {
	pkt := []byte{1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	t.Run("proton_decoy_sni_accepts_nonmatching_cert", func(t *testing.T) {
		cert := makeSelfSignedCert(t, "stealth-relay", []string{"internal.proton.invalid"})
		host, port, stop := startMockStealthServer(t, cert, tls.VersionTLS12, tls.VersionTLS13)
		defer stop()

		b := NewTLSBind(host, port, "accounts.google.com")
		_, _, _ = b.Open(0)
		ep, _ := b.ParseEndpoint(fmt.Sprintf("%s:%d", host, port))
		defer b.Close()

		if err := b.Send([][]byte{pkt}, ep); err != nil {
			t.Fatalf("decoy-SNI stealth mode must tolerate non-matching server cert: %v", err)
		}
	})

	t.Run("rejects_legacy_tls_below_1_2", func(t *testing.T) {
		cert := makeSelfSignedCert(t, "legacy", []string{"cloudflare.com"})
		host, port, stop := startMockStealthServer(t, cert, tls.VersionTLS10, tls.VersionTLS11)
		defer stop()

		b := NewTLSBind(host, port, "cloudflare.com")
		_, _, _ = b.Open(0)
		ep, _ := b.ParseEndpoint(fmt.Sprintf("%s:%d", host, port))
		defer b.Close()

		if err := b.Send([][]byte{pkt}, ep); err == nil {
			t.Fatal("expected TLS < 1.2 handshake to be rejected")
		}
	})

	t.Run("strict_mode_rejects_untrusted_mismatched_and_mitm_certs", func(t *testing.T) {
		validCert, trustedPool := makeCASignedCert(t, "vpn.example", []string{"vpn.example"})
		rogueCert, _ := makeCASignedCert(t, "vpn.example", []string{"vpn.example"})
		selfSigned := makeSelfSignedCert(t, "vpn.example", []string{"vpn.example"})

		cases := []struct {
			name    string
			cert    tls.Certificate
			sni     string
			wantErr bool
		}{
			{"valid_ca_and_matching_sni", validCert, "vpn.example", false},
			{"hostname_mismatch", validCert, "wrong-host.example", true},
			{"self_signed_untrusted", selfSigned, "vpn.example", true},
			{"mitm_rogue_ca", rogueCert, "vpn.example", true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				host, port, stop := startMockStealthServer(t, tc.cert, tls.VersionTLS12, tls.VersionTLS13)
				defer stop()

				b := NewTLSBind(host, port, tc.sni)
				b.SetRootCAs(trustedPool)
				_, _, _ = b.Open(0)
				ep, _ := b.ParseEndpoint(fmt.Sprintf("%s:%d", host, port))
				defer b.Close()

				err := b.Send([][]byte{pkt}, ep)
				if tc.wantErr && err == nil {
					t.Fatalf("%s: expected TLS verification failure, got nil", tc.name)
				}
				if !tc.wantErr && err != nil {
					t.Fatalf("%s: expected valid cert to succeed, got %v", tc.name, err)
				}
			})
		}
	})
}
