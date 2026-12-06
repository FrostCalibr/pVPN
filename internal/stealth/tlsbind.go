package stealth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

const (
	stealthDialTimeout = 10 * time.Second
	stealthBaseBackoff = 200 * time.Millisecond
	stealthMaxBackoff  = 2 * time.Second
)

type transientNetError struct {
	err error
}

func (e *transientNetError) Error() string   { return e.err.Error() }
func (e *transientNetError) Unwrap() error   { return e.err }
func (e *transientNetError) Temporary() bool { return true }
func (e *transientNetError) Timeout() bool {
	var ne net.Error
	return errors.As(e.err, &ne) && ne.Timeout()
}

// TLSBind implements conn.Bind for WireGuard-over-TLS (Stealth protocol).
//
// Matches Proton's StdNetBindTcp lazy-connect pattern:
// - Open() marks the bind as ready without connecting eagerly.
// - The TCP+TLS stream is established on first Send/Receive.
// - TunSafe framing wraps WireGuard packets over the TLS byte stream.
//
// Trust model (verified against ProtonVPN/wireguard-go conn/bind_std_tcp.go):
// Proton Stealth endpoints accept arbitrary decoy SNI values (e.g. popular CDN/web
// domains) to evade SNI-based DPI blocking and do not present WebPKI certificates
// matching the decoy hostname. Accordingly, unless RootCAs is explicitly provided,
// X.509 certificate verification is skipped on the outer TLS transport, while peer
// authentication and payload confidentiality/integrity are provided by the inner
// WireGuard Noise_IKpsk2 handshake using the API-authenticated X25519 peer key.
type TLSBind struct {
	connectMu sync.Mutex

	mu              sync.Mutex
	tcpConn         *net.TCPConn
	tlsConn         *tls.Conn
	endpoint        *TLSEndpoint
	closed          bool
	closeCh         chan struct{}
	dialCancel      context.CancelFunc
	consecutiveErrs int
	fwmark          uint32

	serverAddr string
	sni        string
	rootCAs    *x509.CertPool // optional; nil uses Proton decoy-SNI mode
	writer     *FrameWriter
	reader     *FrameReader
}

// NewTLSBind creates a new TLS-based WireGuard bind.
func NewTLSBind(serverIP string, port int, sni string) *TLSBind {
	return &TLSBind{
		serverAddr: fmt.Sprintf("%s:%d", serverIP, port),
		sni:        sni,
		closeCh:    make(chan struct{}),
	}
}

// SetRootCAs configures an optional trusted CA pool for strict TLS server
// verification (disabling InsecureSkipVerify).
func (b *TLSBind) SetRootCAs(pool *x509.CertPool) {
	b.mu.Lock()
	b.rootCAs = pool
	b.mu.Unlock()
}

// Open puts the bind into listening state. Connection is established lazily.
func (b *TLSBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.closed = false
	b.consecutiveErrs = 0
	b.closeCh = make(chan struct{})
	return []conn.ReceiveFunc{b.makeReceiveFunc()}, port, nil
}

func (b *TLSBind) getIO() (*FrameWriter, *FrameReader, *TLSEndpoint, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, nil, nil, net.ErrClosed
	}
	if b.writer != nil && b.reader != nil && b.endpoint != nil {
		w, r, ep := b.writer, b.reader, b.endpoint
		b.mu.Unlock()
		return w, r, ep, nil
	}
	closeCh := b.closeCh
	b.mu.Unlock()

	// Serialize reconnection attempts outside b.mu so Close() is never blocked
	// by an in-progress dial or TLS handshake.
	b.connectMu.Lock()
	defer b.connectMu.Unlock()

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, nil, nil, net.ErrClosed
	}
	if b.writer != nil && b.reader != nil && b.endpoint != nil {
		w, r, ep := b.writer, b.reader, b.endpoint
		b.mu.Unlock()
		return w, r, ep, nil
	}
	errs := b.consecutiveErrs
	fwmark := b.fwmark
	rootCAs := b.rootCAs
	serverAddr := b.serverAddr
	sni := b.sni
	closeCh = b.closeCh
	b.mu.Unlock()

	// Bounded backoff on repeated transient failures; wakes immediately on Close().
	if errs > 0 {
		wait := stealthBaseBackoff << min(errs-1, 4)
		if wait > stealthMaxBackoff {
			wait = stealthMaxBackoff
		}
		select {
		case <-closeCh:
			return nil, nil, nil, net.ErrClosed
		case <-time.After(wait):
		}
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), stealthDialTimeout)
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		cancel()
		return nil, nil, nil, net.ErrClosed
	}
	b.dialCancel = cancel
	b.mu.Unlock()

	defer func() {
		cancel()
		b.mu.Lock()
		b.dialCancel = nil
		b.mu.Unlock()
	}()

	tcpConn, err := dialStealthTCP(dialCtx, serverAddr, fwmark)
	if err != nil {
		b.noteTransientError()
		if b.isClosed() {
			return nil, nil, nil, net.ErrClosed
		}
		return nil, nil, nil, &transientNetError{err: err}
	}

	tlsConn, err := upgradeStealthTLS(dialCtx, tcpConn, serverAddr, sni, rootCAs)
	if err != nil {
		_ = tcpConn.Close()
		b.noteTransientError()
		if b.isClosed() {
			return nil, nil, nil, net.ErrClosed
		}
		return nil, nil, nil, &transientNetError{err: err}
	}

	writer := NewFrameWriter(tlsConn)
	reader := NewFrameReader(tlsConn)
	addr, _ := netip.ParseAddrPort(serverAddr)
	ep := &TLSEndpoint{addr: addr}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		_ = tlsConn.Close()
		_ = tcpConn.Close()
		return nil, nil, nil, net.ErrClosed
	}
	// Replace any stale half-closed handles cleanly.
	_ = b.closeLocked()
	b.tcpConn = tcpConn
	b.tlsConn = tlsConn
	b.writer = writer
	b.reader = reader
	b.endpoint = ep
	b.consecutiveErrs = 0
	return writer, reader, ep, nil
}

func (b *TLSBind) noteTransientError() {
	b.mu.Lock()
	if b.consecutiveErrs < 10 {
		b.consecutiveErrs++
	}
	b.mu.Unlock()
}

func (b *TLSBind) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

func dialStealthTCP(ctx context.Context, serverAddr string, fwmark uint32) (*net.TCPConn, error) {
	dialer := &net.Dialer{
		Timeout: stealthDialTimeout,
		Control: func(network, address string, c syscall.RawConn) error {
			if fwmark == 0 {
				return nil
			}
			var setsockoptErr error
			err := c.Control(func(fd uintptr) {
				setsockoptErr = syscall.SetsockoptInt(
					int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(fwmark),
				)
			})
			if err != nil {
				return err
			}
			return setsockoptErr
		},
	}

	netConn, err := dialer.DialContext(ctx, "tcp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("TCP dial %s: %w", serverAddr, err)
	}

	tcp := netConn.(*net.TCPConn)
	_ = tcp.SetLinger(0)
	_ = tcp.SetNoDelay(true)
	_ = tcp.SetKeepAlive(true)
	return tcp, nil
}

func upgradeStealthTLS(ctx context.Context, tcp *net.TCPConn, serverAddr, sni string, rootCAs *x509.CertPool) (*tls.Conn, error) {
	tlsConf := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         sni,
		InsecureSkipVerify: rootCAs == nil, // See Trust Model comment on TLSBind.
		RootCAs:            rootCAs,
	}

	tlsConn := tls.Client(tcp, tlsConf)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("TLS handshake %s: %w", serverAddr, err)
	}

	// Small post-handshake delay matching Proton's reference implementation,
	// interruptible if the bind is closed.
	select {
	case <-ctx.Done():
		_ = tlsConn.Close()
		return nil, ctx.Err()
	case <-time.After(100 * time.Millisecond):
	}

	return tlsConn, nil
}

func (b *TLSBind) makeReceiveFunc() conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		_, reader, ep, err := b.getIO()
		if err != nil {
			return 0, err
		}

		n, err := reader.ReadPacket(packets[0])
		if err != nil {
			b.resetIfCurrent(nil, reader)
			if b.isClosed() || errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			return 0, &transientNetError{err: err}
		}
		sizes[0] = n
		eps[0] = ep
		return 1, nil
	}
}

func (b *TLSBind) resetIfCurrent(w *FrameWriter, r *FrameReader) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if (w != nil && b.writer == w) || (r != nil && b.reader == r) {
		_ = b.closeLocked()
	}
}

// Close tears down the TLS and TCP connections idempotently.
func (b *TLSBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.closed {
		b.closed = true
		if b.closeCh != nil {
			close(b.closeCh)
		}
	}
	if b.dialCancel != nil {
		b.dialCancel()
	}
	return b.closeLocked()
}

func (b *TLSBind) closeLocked() error {
	var err error
	if b.tlsConn != nil {
		err = b.tlsConn.Close()
		b.tlsConn = nil
	}
	if b.tcpConn != nil {
		if tcpErr := b.tcpConn.Close(); tcpErr != nil && err == nil {
			err = tcpErr
		}
		b.tcpConn = nil
	}
	b.writer = nil
	b.reader = nil
	return err
}

// SetMark stores the fwmark for SO_MARK on the TCP socket.
func (b *TLSBind) SetMark(mark uint32) error {
	b.mu.Lock()
	b.fwmark = mark
	b.mu.Unlock()
	return nil
}

// Send writes WireGuard packets via TunSafe framing over the TLS connection.
func (b *TLSBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	writer, _, _, err := b.getIO()
	if err != nil {
		return err
	}

	for _, buf := range bufs {
		if err := writer.WritePacket(buf); err != nil {
			b.resetIfCurrent(writer, nil)
			if b.isClosed() {
				return net.ErrClosed
			}
			return err
		}
	}
	return nil
}

// ParseEndpoint parses a string endpoint.
func (b *TLSBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.endpoint = &TLSEndpoint{addr: addr}
	ep := b.endpoint
	b.mu.Unlock()
	return ep, nil
}

// BatchSize returns 1 since TCP is a sequential stream.
func (b *TLSBind) BatchSize() int {
	return 1
}

// TLSEndpoint implements conn.Endpoint for the TLS connection.
type TLSEndpoint struct {
	addr netip.AddrPort
}

func (e *TLSEndpoint) ClearSrc()           {}
func (e *TLSEndpoint) SrcToString() string { return "" }
func (e *TLSEndpoint) DstToString() string { return e.addr.String() }
func (e *TLSEndpoint) DstIP() netip.Addr   { return e.addr.Addr() }
func (e *TLSEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (e *TLSEndpoint) DstToBytes() []byte {
	b, _ := e.addr.MarshalBinary()
	return b
}
