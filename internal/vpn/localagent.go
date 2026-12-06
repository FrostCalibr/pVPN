package vpn

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ProtonVPN/go-vpn-lib/localAgent"
	"github.com/YourDoritos/pvpn/internal/api"
	"github.com/YourDoritos/pvpn/internal/config"
)

const (
	// LocalAgentHost is the address of the Local Agent on the VPN server.
	LocalAgentHost = "10.2.0.1:65432"

	// caExpiryWarnWindow warns operators before the active Local Agent root CA
	// expires so trust bundles can be rotated ahead of the cutoff.
	caExpiryWarnWindow = 90 * 24 * time.Hour

	// ProtonVPNRootCA is the embedded ProtonVPN Root CA certificate for
	// verifying the Local Agent server (NotAfter: 2027-02-15 14:38:00 UTC).
	ProtonVPNRootCA = `-----BEGIN CERTIFICATE-----
MIIFozCCA4ugAwIBAgIBATANBgkqhkiG9w0BAQ0FADBAMQswCQYDVQQGEwJDSDEV
MBMGA1UEChMMUHJvdG9uVlBOIEFHMRowGAYDVQQDExFQcm90b25WUE4gUm9vdCBD
QTAeFw0xNzAyMTUxNDM4MDBaFw0yNzAyMTUxNDM4MDBaMEAxCzAJBgNVBAYTAkNI
MRUwEwYDVQQKEwxQcm90b25WUE4gQUcxGjAYBgNVBAMTEVByb3RvblZQTiBSb290
IENBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAt+BsSsZg7+AuqTq7
vDbPzfygtl9f8fLJqO4amsyOXlI7pquL5IsEZhpWyJIIvYybqS4s1/T7BbvHPLVE
wlrq8A5DBIXcfuXrBbKoYkmpICGc2u1KYVGOZ9A+PH9z4Tr6OXFfXRnsbZToie8t
2Xjv/dZDdUDAqeW89I/mXg3k5x08m2nfGCQDm4gCanN1r5MT7ge56z0MkY3FFGCO
qRwspIEUzu1ZqGSTkG1eQiOYIrdOF5cc7n2APyvBIcfvp/W3cpTOEmEBJ7/14RnX
nHo0fcx61Inx/6ZxzKkW8BMdGGQF3tF6u2M0FjVN0lLH9S0ul1TgoOS56yEJ34hr
JSRTqHuar3t/xdCbKFZjyXFZFNsXVvgJu34CNLrHHTGJj9jiUfFnxWQYMo9UNUd4
a3PPG1HnbG7LAjlvj5JlJ5aqO5gshdnqb9uIQeR2CdzcCJgklwRGCyDT1pm7eoiv
WV19YBd81vKulLzgPavu3kRRe83yl29It2hwQ9FMs5w6ZV/X6ciTKo3etkX9nBD9
ZzJPsGQsBUy7CzO1jK4W01+u3ItmQS+1s4xtcFxdFY8o/q1zoqBlxpe5MQIWN6Qa
lryiET74gMHE/S5WrPlsq/gehxsdgc6GDUXG4dk8vn6OUMa6wb5wRO3VXGEc67IY
m4mDFTYiPvLaFOxtndlUWuCruKcCAwEAAaOBpzCBpDAMBgNVHRMEBTADAQH/MB0G
A1UdDgQWBBSDkIaYhLVZTwyLNTetNB2qV0gkVDBoBgNVHSMEYTBfgBSDkIaYhLVZ
TwyLNTetNB2qV0gkVKFEpEIwQDELMAkGA1UEBhMCQ0gxFTATBgNVBAoTDFByb3Rv
blZQTiBBRzEaMBgGA1UEAxMRUHJvdG9uVlBOIFJvb3QgQ0GCAQEwCwYDVR0PBAQD
AgEGMA0GCSqGSIb3DQEBDQUAA4ICAQCYr7LpvnfZXBCxVIVc2ea1fjxQ6vkTj0zM
htFs3qfeXpMRf+g1NAh4vv1UIwLsczilMt87SjpJ25pZPyS3O+/VlI9ceZMvtGXd
MGfXhTDp//zRoL1cbzSHee9tQlmEm1tKFxB0wfWd/inGRjZxpJCTQh8oc7CTziHZ
ufS+Jkfpc4Rasr31fl7mHhJahF1j/ka/OOWmFbiHBNjzmNWPQInJm+0ygFqij5qs
51OEvubR8yh5Mdq4TNuWhFuTxpqoJ87VKaSOx/Aefca44Etwcj4gHb7LThidw/ky
zysZiWjyrbfX/31RX7QanKiMk2RDtgZaWi/lMfsl5O+6E2lJ1vo4xv9pW8225B5X
eAeXHCfjV/vrrCFqeCprNF6a3Tn/LX6VNy3jbeC+167QagBOaoDA01XPOx7Odhsb
Gd7cJ5VkgyycZgLnT9zrChgwjx59JQosFEG1DsaAgHfpEl/N3YPJh68N7fwN41Cj
zsk39v6iZdfuet/sP7oiP5/gLmA/CIPNhdIYxaojbLjFPkftVjVPn49RqwqzJJPR
N8BOyb94yhQ7KO4F3IcLT/y/dsWitY0ZH4lCnAVV/v2YjWAWS3OWyC8BFx/Jmc3W
DK/yPwECUcPgHIeXiRjHnJt0Zcm23O2Q3RphpU+1SO3XixsXpOVOYP6rJIXW9bMZ
A1gTTlpi7A==
-----END CERTIFICATE-----`
)

// TrustBundleStatus describes the active Local Agent CA trust bundle.
type TrustBundleStatus struct {
	PEM            string
	Source         string
	CertCount      int
	LatestNotAfter time.Time
	ExpiresSoon    bool
	Warning        string
}

// LoadLocalAgentTrustBundle loads and validates the Local Agent CA bundle.
// If a root-owned rotation bundle exists at config.LocalAgentCAFile(), it is
// used exclusively (failing closed if invalid/insecure); otherwise the embedded
// ProtonVPNRootCA is validated. Never falls back to system CAs or insecure TLS.
func LoadLocalAgentTrustBundle(now time.Time) (*TrustBundleStatus, error) {
	rotationPath := config.LocalAgentCAFile()
	info, err := os.Stat(rotationPath)
	if err == nil {
		if info.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("local agent CA bundle %s has insecure writable permissions %04o (must not be group/world-writable)", rotationPath, info.Mode().Perm())
		}
		if os.Geteuid() == 0 {
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				return nil, fmt.Errorf("local agent CA bundle %s must be owned by root (uid=0, got uid=%d)", rotationPath, st.Uid)
			}
		}
		raw, readErr := os.ReadFile(rotationPath)
		if readErr != nil {
			return nil, fmt.Errorf("read local agent CA bundle %s: %w", rotationPath, readErr)
		}
		status, valErr := validateTrustBundle(string(raw), rotationPath, now)
		if valErr != nil {
			return nil, fmt.Errorf("invalid rotation CA bundle %s (refusing insecure fallback): %w", rotationPath, valErr)
		}
		return status, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat local agent CA bundle %s: %w", rotationPath, err)
	}

	return validateTrustBundle(ProtonVPNRootCA, "embedded ProtonVPNRootCA", now)
}

func validateTrustBundle(pemData, source string, now time.Time) (*TrustBundleStatus, error) {
	rest := []byte(pemData)
	var validBlocks []string
	var latestValid time.Time
	var latestExpired time.Time
	var commonNames []string

	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA certificate in %s: %w", source, err)
		}
		if !cert.IsCA {
			return nil, fmt.Errorf("non-CA certificate %q in %s", cert.Subject.CommonName, source)
		}
		if now.Before(cert.NotBefore) {
			continue
		}
		if now.After(cert.NotAfter) {
			if cert.NotAfter.After(latestExpired) {
				latestExpired = cert.NotAfter
			}
			continue
		}
		validBlocks = append(validBlocks, string(pem.EncodeToMemory(block)))
		commonNames = append(commonNames, cert.Subject.CommonName)
		if cert.NotAfter.After(latestValid) {
			latestValid = cert.NotAfter
		}
	}

	if len(validBlocks) == 0 {
		if !latestExpired.IsZero() {
			return nil, fmt.Errorf("Local Agent root CA in %s expired on %s — update pVPN or install a rotated Proton CA bundle at %s",
				source, latestExpired.UTC().Format("2006-01-02 15:04 UTC"), config.LocalAgentCAFile())
		}
		return nil, fmt.Errorf("no valid CA certificates found in %s", source)
	}

	status := &TrustBundleStatus{
		PEM:            strings.Join(validBlocks, ""),
		Source:         source,
		CertCount:      len(validBlocks),
		LatestNotAfter: latestValid,
	}
	if remaining := latestValid.Sub(now); remaining <= caExpiryWarnWindow {
		status.ExpiresSoon = true
		days := int(remaining.Hours() / 24)
		status.Warning = fmt.Sprintf("WARNING: Local Agent root CA (%s, %s) expires in %d days (%s); rotate via %s or update pVPN",
			strings.Join(commonNames, ", "), source, days, latestValid.UTC().Format("2006-01-02"), config.LocalAgentCAFile())
	}
	return status, nil
}

// LocalAgent wraps the go-vpn-lib localAgent.AgentConnection.
type LocalAgent struct {
	mu   sync.RWMutex
	conn *localAgent.AgentConnection

	// State tracking
	state        string
	status       *localAgent.StatusMessage
	lastErr      error
	trustWarning string

	// Channels for synchronization
	connectedCh chan struct{} // closed when agent reaches "Connected" state
	errorCh     chan error    // receives terminal errors

	// Callbacks
	onLog func(string)
}

// SetOnLog sets the log callback safely for concurrent use.
func (la *LocalAgent) SetOnLog(fn func(string)) {
	la.mu.Lock()
	la.onLog = fn
	warn := la.trustWarning
	la.mu.Unlock()
	if warn != "" && fn != nil {
		fn(warn)
	}
}

// NewLocalAgent creates a new Local Agent connection.
// It connects to the Local Agent server via mTLS using the VPN certificate.
func NewLocalAgent(kp *api.KeyPair, cert *api.CertificateResponse, serverDomain string, features *localAgent.Features) (*LocalAgent, error) {
	trust, err := LoadLocalAgentTrustBundle(time.Now())
	if err != nil {
		return nil, fmt.Errorf("local agent trust verification: %w", err)
	}
	if trust.Warning != "" {
		log.Print(trust.Warning)
	}

	la := &LocalAgent{
		connectedCh:  make(chan struct{}),
		errorCh:      make(chan error, 1),
		trustWarning: trust.Warning,
	}

	clientCertPEM := cert.Certificate
	clientKeyPEM := kp.Ed25519.PrivateKeyPKIXPem()

	conn, err := localAgent.NewAgentConnection(
		clientCertPEM,
		clientKeyPEM,
		trust.PEM,
		LocalAgentHost,
		serverDomain,
		la, // implements NativeClient
		features,
		true, // connectivity available
		0,    // default keepalive
		0,    // default keepalive max count
	)
	if err != nil {
		return nil, fmt.Errorf("create local agent connection: %w", err)
	}
	la.conn = conn

	return la, nil
}

// WaitConnected blocks until the Local Agent reaches "Connected" state or times out.
func (la *LocalAgent) WaitConnected(timeout time.Duration) error {
	select {
	case <-la.connectedCh:
		return nil
	case err := <-la.errorCh:
		return fmt.Errorf("local agent error: %w", err)
	case <-time.After(timeout):
		la.mu.RLock()
		state := la.state
		lastErr := la.lastErr
		la.mu.RUnlock()
		if lastErr != nil {
			return fmt.Errorf("local agent timeout waiting for Connected (state=%s, last error=%v)", state, lastErr)
		}
		return fmt.Errorf("local agent timeout waiting for Connected (current state: %s)", state)
	}
}

// Close shuts down the Local Agent connection.
func (la *LocalAgent) Close() {
	if la.conn != nil {
		la.conn.Close()
	}
}

// Status returns the last received status message.
func (la *LocalAgent) Status() *localAgent.StatusMessage {
	la.mu.RLock()
	defer la.mu.RUnlock()
	return la.status
}

// SetFeatures updates the requested features on the connection.
func (la *LocalAgent) SetFeatures(features *localAgent.Features) {
	if la.conn != nil {
		la.conn.SetFeatures(features)
	}
}

// NativeClient interface implementation

func (la *LocalAgent) Log(text string) {
	la.mu.RLock()
	fn := la.onLog
	la.mu.RUnlock()
	if fn != nil {
		fn(text)
	}
}

func (la *LocalAgent) OnState(state string) {
	la.mu.Lock()
	la.state = state
	lastErr := la.lastErr
	la.mu.Unlock()

	consts := localAgent.Constants()
	switch state {
	case consts.StateConnected:
		select {
		case <-la.connectedCh:
			// already closed
		default:
			close(la.connectedCh)
		}
	case consts.StateClientCertificateExpiredError,
		consts.StateClientCertificateUnknownCA,
		consts.StateServerCertificateError:
		var msg string
		if lastErr != nil {
			msg = fmt.Sprintf("local agent TLS/certificate verification failed (%s: %v)", state, lastErr)
		} else {
			msg = fmt.Sprintf("local agent TLS/certificate verification failed (%s)", state)
		}
		select {
		case la.errorCh <- fmt.Errorf("%s", msg):
		default:
		}
	}
}

func (la *LocalAgent) OnError(code int, description string) {
	la.mu.Lock()
	la.lastErr = fmt.Errorf("local agent error %d: %s", code, description)
	la.mu.Unlock()
}

func (la *LocalAgent) OnStatusUpdate(status *localAgent.StatusMessage) {
	la.mu.Lock()
	la.status = status
	la.mu.Unlock()
}

func (la *LocalAgent) OnTlsSessionStarted() {}
func (la *LocalAgent) OnTlsSessionEnded()   {}

// DefaultFeatures returns the default Local Agent features for a VPN connection.
// For Secure Core servers, the "bouncing" feature is set to the entry country code.
func DefaultFeatures(cfg *api.CertificateFeatures, server *api.LogicalServer) *localAgent.Features {
	f := localAgent.NewFeatures()
	f.SetInt("netshield-level", int64(cfg.NetShieldLevel))
	f.SetBool("split-tcp", cfg.SplitTCP)
	f.SetBool("randomized-nat", cfg.RandomNAT)
	f.SetBool("port-forwarding", cfg.PortForwarding)
	if server != nil && server.IsSecureCore() {
		f.SetString("bouncing", server.EntryCountry)
	} else {
		f.SetString("bouncing", "0")
	}
	f.SetBool("jail", false)
	return f
}
