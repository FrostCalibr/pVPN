package vpn

import (
	"fmt"
	"log"
	"net"
	"net/url"
	"os/exec"
	"strings"
	"sync"
)

const (
	tableName    = "pvpn_killswitch"
	reconnectSet = "pvpn_reconnect" // named set of pre-resolved Proton API IPs
)

// KillSwitch manages nftables rules that block all non-VPN traffic.
type KillSwitch struct {
	mu      sync.Mutex
	enabled bool
	// lastServerIP / lastAPIIPs are retained so state remains consistent
	// with the active kernel table across replacement attempts.
	lastServerIP net.IP
	lastAPIIPs   []net.IP

	// Hooks for testing without shelling out to real nft / /var/lib/pvpn.
	runNFT       func(stdin string, args ...string) ([]byte, error)
	writePreboot func(serverIP net.IP, apiIPs []net.IP) error
	clearPreboot func() error
}

// NewKillSwitch creates a kill switch manager.
func NewKillSwitch() (*KillSwitch, error) {
	// Verify nft is available
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, fmt.Errorf("nft not found: %w (is nftables installed?)", err)
	}
	return newKillSwitchWithHooks(execNFT, WritePrebootKillSwitch, ClearPrebootKillSwitch), nil
}

func newKillSwitchWithHooks(
	runNFT func(stdin string, args ...string) ([]byte, error),
	writePreboot func(serverIP net.IP, apiIPs []net.IP) error,
	clearPreboot func() error,
) *KillSwitch {
	return &KillSwitch{
		runNFT:       runNFT,
		writePreboot: writePreboot,
		clearPreboot: clearPreboot,
	}
}

func execNFT(stdin string, args ...string) ([]byte, error) {
	cmd := exec.Command("nft", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

// normalizeIPv4Set validates and deduplicates IPv4 addresses for nftables
// `type ipv4_addr` sets. Valid IPv6 entries are skipped (set is IPv4-only);
// nil or malformed slices return an error.
func normalizeIPv4Set(ips []net.IP) ([]net.IP, error) {
	seen := make(map[string]struct{}, len(ips))
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if len(ip) == 0 || (len(ip) != net.IPv4len && len(ip) != net.IPv6len) {
			return nil, fmt.Errorf("invalid IP address: %v", ip)
		}
		v4 := ip.To4()
		if v4 == nil {
			continue // set is ipv4_addr only
		}
		key := v4.String()
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		v4Copy := make(net.IP, net.IPv4len)
		copy(v4Copy, v4)
		out = append(out, v4Copy)
	}
	return out, nil
}

// Enable atomically activates or replaces the kill switch, allowing only VPN,
// LAN, and pre-resolved API reconnect traffic.
//
// Replacement happens in a single `nft -f -` transaction (`table ...`,
// `delete table ...`, `table ... { ... }`) with apiIPs embedded directly in
// the set definition. If `nft` fails, the previous kernel table and preboot
// state remain completely untouched — there is never a fail-open window.
func (ks *KillSwitch) Enable(serverIP net.IP, apiIPs []net.IP) error {
	if serverIP == nil {
		return fmt.Errorf("invalid IPv4 server IP: <nil>")
	}
	v4Server := serverIP.To4()
	if v4Server == nil {
		return fmt.Errorf("invalid IPv4 server IP: %v", serverIP)
	}
	v4APIs, err := normalizeIPv4Set(apiIPs)
	if err != nil {
		return fmt.Errorf("validate api IPs: %w", err)
	}

	ks.mu.Lock()
	defer ks.mu.Unlock()

	script := buildAtomicRules(v4Server, v4APIs)
	if output, err := ks.runNFT(script, "-f", "-"); err != nil {
		return fmt.Errorf("nft apply failed: %w: %s", err, strings.TrimSpace(string(output)))
	}

	serverCopy := make(net.IP, net.IPv4len)
	copy(serverCopy, v4Server)
	ks.enabled = true
	ks.lastServerIP = serverCopy
	ks.lastAPIIPs = v4APIs

	// Persist the kill switch to disk so that the early-boot systemd
	// oneshot can reinstate the same policy on the next reboot BEFORE any
	// network interface comes up (F-3 fix). Best-effort — a failure here
	// does not invalidate the runtime kill switch, so log and continue.
	if err := ks.writePreboot(serverCopy, v4APIs); err != nil {
		log.Printf("kill switch: failed to persist preboot state: %v (runtime kill switch is still active)", err)
	}

	return nil
}

// Disable removes the kill switch rules and clears the persisted preboot
// state so the early-boot oneshot skips on the next reboot. If deleting the
// kernel table fails and the table is still present, internal state stays
// enabled and preboot state is preserved.
func (ks *KillSwitch) Disable() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()

	if output, err := ks.runNFT("", "delete", "table", "inet", tableName); err != nil {
		// If the table still exists in the kernel, do not lie about state.
		if _, listErr := ks.runNFT("", "list", "table", "inet", tableName); listErr == nil {
			ks.enabled = true
			return fmt.Errorf("nft delete table failed: %w: %s", err, strings.TrimSpace(string(output)))
		}
	}

	ks.enabled = false

	// Clear the preboot state flag so the next reboot does not reinstate
	// the kill switch. The ruleset file is kept on disk for audit.
	if err := ks.clearPreboot(); err != nil {
		log.Printf("kill switch: failed to clear preboot state: %v", err)
	}
	return nil
}

// IsEnabled returns whether the kill switch is active.
func (ks *KillSwitch) IsEnabled() bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.enabled
}

// VerifyKillSwitch checks that the kill switch table is actually present in
// the running nftables ruleset with default-drop output and forward chains.
func VerifyKillSwitch() error {
	cmd := exec.Command("nft", "list", "table", "inet", tableName)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("kill switch table %q not loaded: %w: %s", tableName, err, strings.TrimSpace(string(output)))
	}
	return verifyKillSwitchOutput(string(output))
}

func verifyKillSwitchOutput(body string) error {
	outChain, ok := extractChainBody(body, "chain output {")
	if !ok {
		return fmt.Errorf("kill switch table %q has no output chain: %s", tableName, body)
	}
	if !strings.Contains(outChain, "policy drop") {
		return fmt.Errorf("kill switch table %q output chain is not drop-policy: %s", tableName, outChain)
	}

	fwdChain, ok := extractChainBody(body, "chain forward {")
	if !ok {
		return fmt.Errorf("kill switch table %q has no forward chain (F-16 regression — container traffic would bypass kill switch): %s", tableName, body)
	}
	if !strings.Contains(fwdChain, "policy drop") {
		return fmt.Errorf("kill switch table %q forward chain is not drop-policy: %s", tableName, fwdChain)
	}
	return nil
}

func extractChainBody(body, header string) (string, bool) {
	idx := strings.Index(body, header)
	if idx < 0 {
		return "", false
	}
	rest := body[idx:]
	if end := strings.Index(rest, "\n\t}"); end > 0 {
		return rest[:end], true
	}
	if end := strings.Index(rest, "\n    }"); end > 0 {
		return rest[:end], true
	}
	return rest, true
}

// ResolveAPIHosts resolves the host portion of apiBaseURL to its IPv4
// addresses. Called by the connection layer before Enable so the resolved
// IPs can be seeded into the kill switch's reconnect set while DNS is
// still freely available. Returns an error on parse/lookup failure — the
// caller must decide whether to proceed without an API pinhole.
func ResolveAPIHosts(apiBaseURL string) ([]net.IP, error) {
	u, err := url.Parse(apiBaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse API URL: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("empty host in API URL %q", apiBaseURL)
	}

	addrs, err := net.LookupHost(host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}

	var ips []net.IP
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				ips = append(ips, v4)
			}
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IPv4 addresses for %s", host)
	}
	return ips, nil
}

// RefreshAPIIPs atomically replaces the reconnect set elements while the
// kill switch is live. If nft fails, the existing set elements stay intact.
func (ks *KillSwitch) RefreshAPIIPs(ips []net.IP) error {
	v4s, err := normalizeIPv4Set(ips)
	if err != nil {
		return fmt.Errorf("validate api IPs: %w", err)
	}

	ks.mu.Lock()
	defer ks.mu.Unlock()

	if !ks.enabled || len(v4s) == 0 {
		return nil
	}

	elems := make([]string, len(v4s))
	for i, ip := range v4s {
		elems[i] = ip.String()
	}
	script := fmt.Sprintf("flush set inet %s %s\nadd element inet %s %s { %s }\n",
		tableName, reconnectSet, tableName, reconnectSet, strings.Join(elems, ", "))
	if out, err := ks.runNFT(script, "-f", "-"); err != nil {
		return fmt.Errorf("nft refresh set: %w: %s", err, strings.TrimSpace(string(out)))
	}
	ks.lastAPIIPs = v4s
	return nil
}

func buildAtomicRules(serverIP net.IP, apiIPs []net.IP) string {
	return fmt.Sprintf("table inet %s\ndelete table inet %s\n\n%s",
		tableName, tableName, buildRulesWithAPIs(serverIP, apiIPs))
}

func buildRules(serverIP net.IP) string {
	return buildRulesWithAPIs(serverIP, nil)
}

func buildRulesWithAPIs(serverIP net.IP, apiIPs []net.IP) string {
	elementsLine := ""
	if len(apiIPs) > 0 {
		elems := make([]string, len(apiIPs))
		for i, ip := range apiIPs {
			elems[i] = ip.String()
		}
		elementsLine = fmt.Sprintf("\n        elements = { %s }", strings.Join(elems, ", "))
	}

	return fmt.Sprintf(`table inet %s {
    set %s {
        type ipv4_addr%s
    }

    chain output {
        type filter hook output priority 0; policy drop;

        # Allow loopback
        oifname "lo" accept

        # Allow VPN interface — covers ALL traffic leaving via the tunnel,
        # including in-tunnel DNS to 10.2.0.1. There is deliberately no
        # broad "udp/tcp dport 53 accept" rule: unscoped DNS would leak
        # plaintext queries to the ISP's resolver even with the kill switch
        # engaged (pre-v0.2.1 F-1 finding).
        #
        # "oifname" (string match) is used instead of "oif" (index match)
        # because the runtime kill switch is now installed BEFORE the
        # tunnel interface exists — Step 0 of the connect flow — so it
        # can shield the handshake to the new server IP. "oif" resolves
        # to an interface index at load time and fails with "Interface
        # does not exist" when pvpn0 is not up yet. "oifname" tolerates
        # the absent interface and matches by name once it appears.
        oifname "%s" accept

        # Allow traffic to VPN server (so the underlying WireGuard UDP
        # handshake can reach the endpoint over the real NIC)
        ip daddr %s accept

        # Allow pre-resolved Proton API IPs. Seeded atomically in
        # KillSwitch.Enable before the drop policy takes effect, so reconnect
        # can still fetch a fresh cert without any DNS egress over the real NIC.
        ip daddr @%s accept

        # Allow LAN traffic
        ip daddr 10.0.0.0/8 accept
        ip daddr 172.16.0.0/12 accept
        ip daddr 192.168.0.0/16 accept

        # Allow DHCP lease renewal
        udp dport { 67, 68 } accept
        ip6 daddr fe80::/10 udp dport { 546, 547 } accept

        # NOTE: there is deliberately no "ct state established,related
        # accept" rule. Pre-v0.2.1 had one, but it was unscoped — any TCP
        # socket that existed BEFORE the kill switch went up kept
        # exchanging traffic over the real NIC, defeating the kill switch
        # for mid-session connects (F-2 finding). In-tunnel return traffic
        # is already covered by "oifname pvpn0 accept" above, so we don't
        # need a ct state rule at all.

        # Drop everything else
        drop
    }

    # F-16b fix: forwarded-traffic chain. The output chain above only
    # fires for packets ORIGINATED by the host netns; traffic coming
    # out of a container (Docker, Podman, libvirt/KVM bridge, LXC) is
    # FORWARDED through the host and never touches output. Without
    # this chain, any such forwarded packet bypasses the kill switch
    # entirely and goes wherever routing sends it — and when pvpn0 is
    # momentarily down during a reconnect window, that was observed
    # to be the real NIC, leaking container traffic via the ISP.
    #
    # The rules mirror the output-chain allowlist (minus loopback,
    # which is never forwarded, and minus DHCP, which is never
    # forwarded either), so the forward policy is symmetric with
    # output: egress via pvpn0, or via a legit LAN subnet, or drop.
    chain forward {
        type filter hook forward priority filter; policy drop;

        # Forwarded out the VPN tunnel — the normal path for
        # container/VM internet traffic once everything is healthy.
        oifname "%s" accept

        # Forwarded to the VPN server itself or the reconnect API —
        # rare for forwarded packets but keeps the chain symmetric
        # with the output chain so corner-case router-style setups
        # don't silently break.
        ip daddr %s accept
        ip daddr @%s accept

        # Forwarded to legit LAN ranges. This also covers the
        # common case of container-to-container traffic on a Docker
        # bridge (docker0 is inside 172.16.0.0/12) and libvirt /
        # KVM bridged VMs on 192.168.x.y.
        ip daddr 10.0.0.0/8 accept
        ip daddr 172.16.0.0/12 accept
        ip daddr 192.168.0.0/16 accept

        drop
    }
}
`, tableName, reconnectSet, elementsLine, InterfaceName, serverIP.String(), reconnectSet, InterfaceName, serverIP.String(), reconnectSet)
}
