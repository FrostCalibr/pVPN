package vpn

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

// The kill switch is a thin wrapper around `nft -f -`. We can't (and shouldn't)
// shell out to nft in a unit test, but we can verify that buildRules produces
// a ruleset that:
//   1. Drops by default (the whole point of a kill switch).
//   2. Allows only the specific traffic we intend to allow.
//   3. References the right interface name, table name, and server IP.
//
// A regression here is catastrophic (traffic leaks outside the tunnel), so
// this test asserts on the exact strings the daemon hands to nft.

func TestBuildRules_ContainsServerIP(t *testing.T) {
	ip := net.ParseIP("203.0.113.42")
	rules := buildRules(ip)
	if !strings.Contains(rules, "ip daddr 203.0.113.42 accept") {
		t.Errorf("ruleset does not allow server IP %s:\n%s", ip, rules)
	}
}

func TestBuildRules_ContainsInterfaceName(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	// Must allow traffic OUT the VPN interface (otherwise the tunnel itself
	// would be blocked by the default-drop policy). F-9 regression guard:
	// use `oifname` (string match) instead of `oif` (index match) so the
	// rule can be loaded BEFORE the pvpn0 interface exists at Step 0 of the
	// connect flow.
	wanted := `oifname "` + InterfaceName + `" accept`
	if !strings.Contains(rules, wanted) {
		t.Errorf("ruleset does not allow VPN interface %q:\n%s", InterfaceName, rules)
	}
}

func TestBuildRules_ContainsTableAndSet(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	// The table and set names must match what Disable / Enable / RefreshAPIIPs
	// reference, otherwise those operations will fail at runtime.
	if !strings.Contains(rules, "table inet "+tableName) {
		t.Errorf("ruleset missing table %q:\n%s", tableName, rules)
	}
	if !strings.Contains(rules, "set "+reconnectSet+" {") {
		t.Errorf("ruleset missing reconnect set %q:\n%s", reconnectSet, rules)
	}
	if !strings.Contains(rules, "ip daddr @"+reconnectSet+" accept") {
		t.Errorf("ruleset does not reference reconnect set in output chain:\n%s", rules)
	}
}

func TestBuildRules_DefaultPolicyIsDrop(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	// The kill switch is only a kill switch if the chain defaults to drop.
	// If someone ever flips this to `policy accept` the whole thing becomes
	// a no-op and we leak.
	if !strings.Contains(rules, "policy drop") {
		t.Errorf("output chain policy is not drop:\n%s", rules)
	}
	// Explicit drop at the end of the chain as a safety net.
	if !strings.Contains(rules, "        drop\n") {
		t.Errorf("explicit trailing drop missing:\n%s", rules)
	}
}

func TestBuildRules_AllowsLoopback(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	if !strings.Contains(rules, `oifname "lo" accept`) {
		t.Errorf("ruleset does not allow loopback:\n%s", rules)
	}
}

func TestBuildRules_AllowsRFC1918LAN(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	// LAN ranges must all be present — users on split networks will
	// lose local access otherwise and blame the VPN.
	for _, cidr := range []string{
		"ip daddr 10.0.0.0/8 accept",
		"ip daddr 172.16.0.0/12 accept",
		"ip daddr 192.168.0.0/16 accept",
	} {
		if !strings.Contains(rules, cidr) {
			t.Errorf("ruleset missing LAN rule %q:\n%s", cidr, rules)
		}
	}
}

func TestBuildRules_AllowsDHCP(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	// Without DHCP lease renewal allowed, long-running clients lose their
	// IP lease and drop off the network.
	if !strings.Contains(rules, "udp dport { 67, 68 } accept") {
		t.Errorf("ruleset does not allow DHCPv4:\n%s", rules)
	}
	if !strings.Contains(rules, "udp dport { 546, 547 } accept") {
		t.Errorf("ruleset does not allow DHCPv6:\n%s", rules)
	}
}

func TestBuildRules_NoBroadDNSAllow(t *testing.T) {
	// F-1 regression guard. Pre-v0.2.1, the ruleset had unscoped
	// `udp/tcp dport 53 accept` rules that let any local process send
	// plaintext DNS to the ISP's resolver even with the kill switch
	// engaged. DNS must instead flow over the tunnel (covered by
	// `oifname "pvpn0" accept`) with Proton API IPs pre-seeded in the
	// reconnect set for the reconnect path.
	rules := buildRules(net.ParseIP("1.2.3.4"))
	for _, line := range strings.Split(rules, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue // doc comments in the ruleset are allowed
		}
		if strings.Contains(line, "dport 53 accept") && !strings.Contains(line, `oifname "`) {
			t.Errorf("ruleset contains unscoped DNS allow %q (F-1 regression):\n%s", line, rules)
		}
	}
}

func TestBuildRules_NoBroadEstablishedAllow(t *testing.T) {
	// F-2 regression guard. Pre-v0.2.1, the ruleset unconditionally
	// accepted `ct state established,related`, which let pre-existing
	// TCP sockets keep exchanging traffic over the real NIC after the
	// kill switch went up. In-tunnel return traffic is already covered
	// by `oif "pvpn0" accept`, so no ct state rule is needed at all.
	rules := buildRules(net.ParseIP("1.2.3.4"))
	for _, line := range strings.Split(rules, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue // doc comment in the ruleset is allowed
		}
		if strings.Contains(line, "ct state established") {
			t.Errorf("ruleset contains ct state established accept %q (F-2 regression):\n%s", line, rules)
		}
	}
}

func TestBuildRules_IPv6NoLeak(t *testing.T) {
	// IPv6 leak prevention: the current ruleset is IPv4-only (inet family
	// catches both, default-drop policy blocks v6). We only explicitly allow
	// v6 link-local for DHCPv6. Make sure we DON'T accidentally accept any
	// broader v6 range — that would silently leak v6 traffic outside the
	// tunnel.
	rules := buildRules(net.ParseIP("1.2.3.4"))

	// Explicitly disallowed patterns (would indicate a v6 leak if present).
	forbidden := []string{
		"ip6 daddr ::/0 accept",
		"ip6 nexthdr tcp accept",
	}
	for _, f := range forbidden {
		if strings.Contains(rules, f) {
			t.Errorf("ruleset contains suspicious v6 accept %q:\n%s", f, rules)
		}
	}
}

func TestBuildRules_HasForwardChain(t *testing.T) {
	// F-16b regression guard. The output chain alone only inspects
	// host-originated traffic. Forwarded traffic (containers, VMs,
	// bridges) MUST also be filtered or the whole kill switch is
	// bypassable by running wget inside a Docker container during
	// a reconnect window.
	rules := buildRules(net.ParseIP("1.2.3.4"))
	if !strings.Contains(rules, "chain forward {") {
		t.Errorf("ruleset missing forward chain (F-16b regression):\n%s", rules)
	}
	if !strings.Contains(rules, "type filter hook forward priority filter; policy drop;") {
		t.Errorf("forward chain missing or wrong hook/policy (F-16b regression):\n%s", rules)
	}
}

func TestBuildRules_ForwardChainAllowsTunnelAndLAN(t *testing.T) {
	// The forward chain must let container → tunnel and container →
	// legit LAN work, otherwise turning the kill switch on breaks
	// every Docker user's network.
	rules := buildRules(net.ParseIP("1.2.3.4"))

	// Split out only the forward chain body for precise assertions.
	fwdStart := strings.Index(rules, "chain forward {")
	if fwdStart < 0 {
		t.Fatalf("forward chain not present:\n%s", rules)
	}
	fwdEnd := strings.Index(rules[fwdStart:], "\n    }")
	if fwdEnd < 0 {
		t.Fatalf("forward chain not terminated:\n%s", rules[fwdStart:])
	}
	fwdBody := rules[fwdStart : fwdStart+fwdEnd]

	required := []string{
		`oifname "` + InterfaceName + `" accept`, // container → tunnel
		`ip daddr 10.0.0.0/8 accept`,
		`ip daddr 172.16.0.0/12 accept`, // docker0 is inside this
		`ip daddr 192.168.0.0/16 accept`,
		`drop`,
	}
	for _, r := range required {
		if !strings.Contains(fwdBody, r) {
			t.Errorf("forward chain missing %q:\n%s", r, fwdBody)
		}
	}
}

func TestBuildRules_ForwardChainNoBroadAccept(t *testing.T) {
	// Defensive: the forward chain must not accidentally contain an
	// unconditional accept like `ct state established,related accept`
	// or `accept` on a bare line. Either would make the kill switch
	// a no-op for forwarded traffic.
	rules := buildRules(net.ParseIP("1.2.3.4"))
	fwdStart := strings.Index(rules, "chain forward {")
	if fwdStart < 0 {
		return // covered by TestBuildRules_HasForwardChain
	}
	fwdBody := rules[fwdStart:]
	end := strings.Index(fwdBody, "\n    }")
	if end > 0 {
		fwdBody = fwdBody[:end]
	}
	for _, line := range strings.Split(fwdBody, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "ct state established") {
			t.Errorf("forward chain contains ct state established accept (F-16b regression): %q", trimmed)
		}
	}
}

func TestBuildRules_StableAcrossServerIPs(t *testing.T) {
	// Structural rules (policy, LAN, DNS, DHCP, established) should be
	// identical regardless of which server IP is plugged in. Only the
	// `ip daddr <server>` line should change. This is a sanity check
	// against future refactors that might accidentally bake the IP
	// somewhere it shouldn't be.
	a := buildRules(net.ParseIP("10.11.12.13"))
	b := buildRules(net.ParseIP("203.0.113.254"))

	// Strip the server-IP line from both and expect the rest to match.
	stripServerLine := func(s string) string {
		var out []string
		for _, line := range strings.Split(s, "\n") {
			if strings.Contains(line, "ip daddr 10.11.12.13") ||
				strings.Contains(line, "ip daddr 203.0.113.254") {
				continue
			}
			out = append(out, line)
		}
		return strings.Join(out, "\n")
	}
	if stripServerLine(a) != stripServerLine(b) {
		t.Errorf("ruleset structure differs between server IPs (only the\nserver-IP line should vary)")
	}
}

func TestKillSwitch_AtomicEnableAndFailureStages(t *testing.T) {
	srv1 := net.ParseIP("198.51.100.10")
	srv2 := net.ParseIP("203.0.113.20")
	api1 := []net.IP{net.ParseIP("185.159.159.148")}
	api2 := []net.IP{net.ParseIP("185.159.158.10")}

	t.Run("initial_nft_apply_failure_does_not_enable_or_clear_preboot", func(t *testing.T) {
		var calls [][]string
		clearCalls := 0
		writeCalls := 0
		ks := newKillSwitchWithHooks(
			func(stdin string, args ...string) ([]byte, error) {
				calls = append(calls, args)
				return []byte("syntax error"), fmt.Errorf("exit 1")
			},
			func(net.IP, []net.IP) error { writeCalls++; return nil },
			func() error { clearCalls++; return nil },
		)

		if err := ks.Enable(srv1, api1); err == nil {
			t.Fatal("expected Enable to fail")
		}
		if ks.IsEnabled() {
			t.Fatal("ks.IsEnabled() must remain false on initial failure")
		}
		if len(calls) != 1 || calls[0][0] != "-f" {
			t.Fatalf("expected single atomic nft -f - call without prior delete, got %v", calls)
		}
		if clearCalls != 0 || writeCalls != 0 {
			t.Fatalf("expected 0 preboot clear/write calls on failure, got clear=%d write=%d", clearCalls, writeCalls)
		}
	})

	t.Run("replacement_nft_failure_preserves_previous_state_and_preboot", func(t *testing.T) {
		failNext := false
		clearCalls := 0
		var persistedSrv net.IP
		var persistedAPIs []net.IP

		ks := newKillSwitchWithHooks(
			func(stdin string, args ...string) ([]byte, error) {
				if failNext {
					return []byte("batch failed"), fmt.Errorf("exit 1")
				}
				return nil, nil
			},
			func(s net.IP, a []net.IP) error {
				persistedSrv = s
				persistedAPIs = a
				return nil
			},
			func() error { clearCalls++; return nil },
		)

		if err := ks.Enable(srv1, api1); err != nil {
			t.Fatalf("initial Enable failed: %v", err)
		}
		if !ks.IsEnabled() {
			t.Fatal("expected enabled after initial Enable")
		}

		failNext = true
		if err := ks.Enable(srv2, api2); err == nil {
			t.Fatal("expected replacement Enable to fail")
		}
		if !ks.IsEnabled() {
			t.Fatal("ks.IsEnabled() must remain true after failed replacement")
		}
		if !ks.lastServerIP.Equal(srv1) || len(ks.lastAPIIPs) != 1 || !ks.lastAPIIPs[0].Equal(api1[0]) {
			t.Fatalf("previous server/API state overwritten on failed replacement: srv=%v apis=%v", ks.lastServerIP, ks.lastAPIIPs)
		}
		if clearCalls != 0 {
			t.Fatalf("ClearPrebootKillSwitch called %d times during replacement, want 0", clearCalls)
		}
		if !persistedSrv.Equal(srv1) || len(persistedAPIs) != 1 || !persistedAPIs[0].Equal(api1[0]) {
			t.Fatalf("persisted preboot state overwritten: srv=%v apis=%v", persistedSrv, persistedAPIs)
		}
	})

	t.Run("invalid_server_or_api_ip_fails_before_touching_nft", func(t *testing.T) {
		nftCalls := 0
		clearCalls := 0
		ks := newKillSwitchWithHooks(
			func(string, ...string) ([]byte, error) { nftCalls++; return nil, nil },
			func(net.IP, []net.IP) error { return nil },
			func() error { clearCalls++; return nil },
		)
		if err := ks.Enable(srv1, api1); err != nil {
			t.Fatal(err)
		}
		nftCalls = 0

		if err := ks.Enable(net.ParseIP("2001:db8::1"), api1); err == nil {
			t.Fatal("expected IPv6 serverIP to be rejected")
		}
		if err := ks.Enable(srv2, []net.IP{net.IP{1, 2}}); err == nil {
			t.Fatal("expected malformed apiIP to be rejected")
		}
		if nftCalls != 0 || clearCalls != 0 || !ks.IsEnabled() {
			t.Fatalf("invalid input touched nft/state: nftCalls=%d clearCalls=%d enabled=%v", nftCalls, clearCalls, ks.IsEnabled())
		}
	})

	t.Run("preboot_write_failure_keeps_runtime_killswitch_active", func(t *testing.T) {
		ks := newKillSwitchWithHooks(
			func(string, ...string) ([]byte, error) { return nil, nil },
			func(net.IP, []net.IP) error { return fmt.Errorf("disk full") },
			func() error { return nil },
		)
		if err := ks.Enable(srv1, api1); err != nil {
			t.Fatalf("Enable should succeed best-effort when preboot write fails: %v", err)
		}
		if !ks.IsEnabled() {
			t.Fatal("runtime kill switch should remain enabled")
		}
	})

	t.Run("refresh_api_ips_atomic_and_preserves_on_error", func(t *testing.T) {
		var scripts []string
		failRefresh := false
		ks := newKillSwitchWithHooks(
			func(stdin string, args ...string) ([]byte, error) {
				scripts = append(scripts, stdin)
				if failRefresh {
					return []byte("nft error"), fmt.Errorf("exit 1")
				}
				return nil, nil
			},
			func(net.IP, []net.IP) error { return nil },
			func() error { return nil },
		)
		if err := ks.Enable(srv1, api1); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(scripts[0], "elements = { 185.159.159.148 }") {
			t.Fatalf("atomic enable script missing inline seeded API IP:\n%s", scripts[0])
		}

		failRefresh = true
		if err := ks.RefreshAPIIPs(api2); err == nil {
			t.Fatal("expected RefreshAPIIPs error")
		}
		if len(ks.lastAPIIPs) != 1 || !ks.lastAPIIPs[0].Equal(api1[0]) {
			t.Fatalf("lastAPIIPs mutated on failed RefreshAPIIPs: %v", ks.lastAPIIPs)
		}
		if !strings.Contains(scripts[1], "flush set inet "+tableName+" "+reconnectSet) {
			t.Fatalf("RefreshAPIIPs script did not flush set atomically:\n%s", scripts[1])
		}
	})

	t.Run("disable_failure_with_live_table_preserves_enabled_state", func(t *testing.T) {
		clearCalls := 0
		ks := newKillSwitchWithHooks(
			func(stdin string, args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "delete" {
					return []byte("permission denied"), fmt.Errorf("exit 1")
				}
				// list succeeds -> table still exists
				return []byte("table inet pvpn_killswitch {}"), nil
			},
			func(net.IP, []net.IP) error { return nil },
			func() error { clearCalls++; return nil },
		)
		if err := ks.Enable(srv1, api1); err != nil {
			t.Fatal(err)
		}
		if err := ks.Disable(); err == nil {
			t.Fatal("expected Disable error when delete fails and table remains")
		}
		if !ks.IsEnabled() {
			t.Fatal("ks.IsEnabled() must remain true when table still exists in kernel")
		}
		if clearCalls != 0 {
			t.Fatalf("ClearPrebootKillSwitch called despite live table: %d", clearCalls)
		}
	})
}

func TestVerifyKillSwitchOutput_RequiresBothChainsPolicyDrop(t *testing.T) {
	valid := `table inet pvpn_killswitch {
	chain output {
		type filter hook output priority filter; policy drop;
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}`
	if err := verifyKillSwitchOutput(valid); err != nil {
		t.Fatalf("valid output rejected: %v", err)
	}

	fwdAccept := strings.Replace(valid, "forward priority filter; policy drop;", "forward priority filter; policy accept;", 1)
	if err := verifyKillSwitchOutput(fwdAccept); err == nil {
		t.Fatal("expected verifyKillSwitchOutput to reject policy accept on forward chain")
	}
}
