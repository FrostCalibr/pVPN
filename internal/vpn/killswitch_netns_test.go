package vpn

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func requireNetnsTest(t *testing.T) {
	t.Helper()
	if os.Getenv("PVPN_NETNS_TEST") != "1" {
		t.Skip("set PVPN_NETNS_TEST=1 inside a throwaway netns to run this")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root (or userns uid 0)")
	}
}

func useTempPrebootPaths(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	origDir, origRules, origState, origAPIs := prebootDir, prebootRulesPath, prebootStatePath, apiIPsPath
	prebootDir = dir
	prebootRulesPath = filepath.Join(dir, "preboot.nft")
	prebootStatePath = filepath.Join(dir, "killswitch.state")
	apiIPsPath = filepath.Join(dir, "api-ips.txt")
	t.Cleanup(func() {
		prebootDir = origDir
		prebootRulesPath = origRules
		prebootStatePath = origState
		apiIPsPath = origAPIs
	})
	return dir
}

// TestNetNS_KillSwitchAtomicReplacement verifies that KillSwitch.Enable
// installs the ruleset and seeds API IPs atomically, and that a failed
// replacement leaves the previous working table and preboot state intact.
func TestNetNS_KillSwitchAtomicReplacement(t *testing.T) {
	requireNetnsTest(t)
	useTempPrebootPaths(t)

	ks, err := NewKillSwitch()
	if err != nil {
		t.Fatalf("NewKillSwitch: %v", err)
	}
	t.Cleanup(func() { _ = ks.Disable() })

	srv1 := net.ParseIP("198.51.100.10")
	api1 := []net.IP{net.ParseIP("185.159.159.148")}
	if err := ks.Enable(srv1, api1); err != nil {
		t.Fatalf("initial Enable: %v", err)
	}
	if err := VerifyKillSwitch(); err != nil {
		t.Fatalf("VerifyKillSwitch after initial Enable: %v", err)
	}

	// Attempt replacement with an invalid server IP (nil) — must fail AND
	// keep the existing ruleset + preboot state intact.
	if err := ks.Enable(nil, []net.IP{net.ParseIP("203.0.113.99")}); err == nil {
		t.Fatal("expected Enable(nil, ...) to fail")
	}
	if !ks.IsEnabled() {
		t.Fatal("ks.IsEnabled() became false after failed replacement")
	}
	if _, err := os.Stat(prebootStatePath); err != nil {
		t.Fatalf("preboot state flag lost after failed replacement: %v", err)
	}
	out, err := exec.Command("nft", "list", "table", "inet", tableName).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list table after failed replacement: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "198.51.100.10") || !strings.Contains(string(out), "185.159.159.148") {
		t.Fatalf("previous ruleset was not preserved on failed replacement:\n%s", out)
	}
}

// TestNetNS_PrebootAndRuntimeForwarding tests actual packet forwarding across
// a router netns (client -> router -> server) for both buildPrebootRules and
// buildRules: public IPv4 and public IPv6 forwarded traffic must be dropped,
// while LAN IPv4 and tunnel (pvpn0) IPv4 forwarded traffic succeed.
func TestNetNS_PrebootAndRuntimeForwarding(t *testing.T) {
	requireNetnsTest(t)

	// Enable IPv4 and IPv6 forwarding in the router netns.
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		t.Fatalf("enable ipv4 forwarding: %v", err)
	}
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1\n"), 0o644); err != nil {
		t.Fatalf("enable ipv6 forwarding: %v", err)
	}
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/all/accept_dad", []byte("0\n"), 0o644)
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/default/accept_dad", []byte("0\n"), 0o644)

	// Spawn two persistent child netns holders via unshare -n sleep.
	startNetnsHolder := func(name string) (int, func()) {
		cmd := exec.Command("unshare", "-n", "sleep", "60")
		if err := cmd.Start(); err != nil {
			t.Fatalf("start %s netns: %v", name, err)
		}
		// Wait briefly for /proc/<pid>/ns/net to reflect the new netns.
		nsPath := fmt.Sprintf("/proc/%d/ns/net", cmd.Process.Pid)
		deadline := time.Now().Add(2 * time.Second)
		parentNS, _ := os.Readlink("/proc/self/ns/net")
		for time.Now().Before(deadline) {
			if childNS, err := os.Readlink(nsPath); err == nil && childNS != "" && childNS != parentNS {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		return cmd.Process.Pid, func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}

	clientPID, stopClient := startNetnsHolder("client")
	defer stopClient()
	serverPID, stopServer := startNetnsHolder("server")
	defer stopServer()

	openNS := func(pid int) *os.File {
		f, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", pid))
		if err != nil {
			t.Fatalf("open ns for pid %d: %v", pid, err)
		}
		return f
	}
	clientNS := openNS(clientPID)
	defer clientNS.Close()
	serverNS := openNS(serverPID)
	defer serverNS.Close()

	createVeth := func(hostName, peerName string, targetNS *os.File) netlink.Link {
		la := netlink.NewLinkAttrs()
		la.Name = hostName
		v := &netlink.Veth{LinkAttrs: la, PeerName: peerName}
		if err := netlink.LinkAdd(v); err != nil {
			t.Fatalf("LinkAdd %s<->%s: %v", hostName, peerName, err)
		}
		hostLink, err := netlink.LinkByName(hostName)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = netlink.LinkDel(hostLink) })
		peerLink, err := netlink.LinkByName(peerName)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetNsFd(peerLink, int(targetNS.Fd())); err != nil {
			t.Fatalf("LinkSetNsFd %s: %v", peerName, err)
		}
		return hostLink
	}

	addAddrAndUp := func(link netlink.Link, cidrs ...string) {
		for _, c := range cidrs {
			addr, err := netlink.ParseAddr(c)
			if err != nil {
				t.Fatal(err)
			}
			if addr.IP.To4() == nil {
				addr.Flags |= unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(link, addr); err != nil {
				t.Fatalf("AddrAdd %s on %s: %v", c, link.Attrs().Name, err)
			}
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatalf("LinkSetUp %s: %v", link.Attrs().Name, err)
		}
	}

	// veth-c <-> c0 (client subnet 172.20.0.0/24, fd00:20::/64)
	vethC := createVeth("veth-c", "c0", clientNS)
	addAddrAndUp(vethC, "172.20.0.1/24", "fd00:20::1/64")

	// veth-s <-> s0 (public WAN + LAN + public IPv6 stand-in)
	vethS := createVeth("veth-s", "s0", serverNS)
	addAddrAndUp(vethS, "198.18.0.1/24", "10.9.9.1/24", "2001:db8:1::1/64")

	// pvpn0 <-> s_tun (tunnel stand-in)
	vethTun := createVeth(InterfaceName, "s_tun", serverNS)
	addAddrAndUp(vethTun, "198.18.2.1/24")

	nsRun := func(pid int, script string) {
		out, err := exec.Command("nsenter", fmt.Sprintf("--net=/proc/%d/ns/net", pid), "sh", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("nsenter pid %d (%s): %v\n%s", pid, script, err, out)
		}
	}

	nsRun(clientPID, `
echo 0 > /proc/sys/net/ipv6/conf/all/accept_dad
echo 0 > /proc/sys/net/ipv6/conf/c0/accept_dad
ip link set lo up
ip link set c0 up
ip addr add 172.20.0.2/24 dev c0
ip -6 addr add fd00:20::2/64 nodad dev c0
ip route add default via 172.20.0.1
ip -6 route add default via fd00:20::1
`)

	nsRun(serverPID, `
echo 0 > /proc/sys/net/ipv6/conf/all/accept_dad
echo 0 > /proc/sys/net/ipv6/conf/s0/accept_dad
ip link set lo up
ip link set s0 up
ip addr add 198.18.0.2/24 dev s0
ip addr add 10.9.9.2/24 dev s0
ip -6 addr add 2001:db8:1::2/64 nodad dev s0
ip route add 172.20.0.0/24 via 198.18.0.1
ip -6 route add fd00:20::/64 via 2001:db8:1::1
ip link set s_tun up
ip addr add 198.18.2.2/24 dev s_tun
# Allow asymmetric return check in the test sink netns for the s_tun probe.
echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter
echo 0 > /proc/sys/net/ipv4/conf/s_tun/rp_filter
`)

	// Wait for DAD / routes settle
	time.Sleep(50 * time.Millisecond)

	// Start a tiny UDP echo/counter python listener in server netns? No: use Go or check via tcpdump/nft counters!
	// Using nft counters on server s0 / s_tun input is deterministic and zero-dependency.
	nsRun(serverPID, `nft -f - <<'EOF'
table inet srv_cnt {
    chain input {
        type filter hook input priority 0; policy accept;
        ip daddr 198.18.0.2 udp dport 9999 counter
        ip daddr 10.9.9.2 udp dport 9999 counter
        ip daddr 198.18.2.2 udp dport 9999 counter
        ip6 daddr 2001:db8:1::2 udp dport 9999 counter
    }
}
EOF`)

	// Helper to send 5 UDP packets from client to target via python/bash/perl?
	// Let's check using a tiny inline python3 or Go? Actually python3 might not be guaranteed, wait:
	// we have /bin/sh + we can use Go via `os.Executable()`! Let's check: wait — in a test binary,
	// if we set env PVPN_UDP_SEND=target:port, we can handle it in TestMain or a test!
	// Even simpler: check if python3 exists or use a TestHelper in this file!
	sendPackets := func(target string) {
		cmd := exec.Command("nsenter", fmt.Sprintf("--net=/proc/%d/ns/net", clientPID), os.Args[0], "-test.run=^TestNetNS_UDPHelper$")
		cmd.Env = append(os.Environ(), "PVPN_UDP_HELPER_TARGET="+target)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sendPackets(%s) failed: %v\n%s", target, err, out)
		}
	}

	readCounters := func() string {
		out, err := exec.Command("nsenter", fmt.Sprintf("--net=/proc/%d/ns/net", serverPID), "nft", "list", "table", "inet", "srv_cnt").CombinedOutput()
		if err != nil {
			t.Fatalf("readCounters: %v\n%s", err, out)
		}
		return string(out)
	}

	resetCounters := func() {
		nsRun(serverPID, "nft reset counters table inet srv_cnt >/dev/null || nft flush table inet srv_cnt")
		nsRun(serverPID, `nft -f - <<'EOF'
table inet srv_cnt
delete table inet srv_cnt
table inet srv_cnt {
    chain input {
        type filter hook input priority 0; policy accept;
        ip daddr 198.18.0.2 udp dport 9999 counter
        ip daddr 10.9.9.2 udp dport 9999 counter
        ip daddr 198.18.2.2 udp dport 9999 counter
        ip6 daddr 2001:db8:1::2 udp dport 9999 counter
    }
}
EOF`)
	}

	extractCount := func(nftOut, addr string) int {
		for _, line := range strings.Split(nftOut, "\n") {
			if strings.Contains(line, addr) {
				idx := strings.Index(line, "packets ")
				if idx >= 0 {
					var pkts int
					_, _ = fmt.Sscanf(line[idx:], "packets %d", &pkts)
					return pkts
				}
			}
		}
		return -1
	}

	verifyPhase := func(name string, rules string, expectPublicDrop bool) {
		t.Run(name, func(t *testing.T) {
			if rules != "" {
				t.Cleanup(func() {
					_ = exec.Command("nft", "delete", "table", "inet", tableName).Run()
				})
				cmd := exec.Command("nft", "-f", "-")
				cmd.Stdin = strings.NewReader(rules)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("apply %s rules: %v\n%s", name, err, out)
				}
			}

			resetCounters()
			sendPackets("198.18.0.2:9999")
			sendPackets("10.9.9.2:9999")
			sendPackets("198.18.2.2:9999")
			sendPackets("[2001:db8:1::2]:9999")
			time.Sleep(50 * time.Millisecond)

			cntOut := readCounters()
			wantPublic := 5
			if expectPublicDrop {
				wantPublic = 0
			}
			if got := extractCount(cntOut, "198.18.0.2"); got != wantPublic {
				t.Errorf("%s: public IPv4 forwarded packets = %d, want %d\n%s", name, got, wantPublic, cntOut)
			}
			if got := extractCount(cntOut, "2001:db8:1::2"); got != wantPublic {
				t.Errorf("%s: public IPv6 forwarded packets = %d, want %d\n%s", name, got, wantPublic, cntOut)
			}
			if got := extractCount(cntOut, "10.9.9.2"); got != 5 {
				t.Errorf("%s: LAN IPv4 forwarded packets = %d, want 5\n%s", name, got, cntOut)
			}
			if got := extractCount(cntOut, "198.18.2.2"); got != 5 {
				t.Errorf("%s: tunnel pvpn0 forwarded packets = %d, want 5\n%s", name, got, cntOut)
			}
		})
	}

	// Warm ARP/NDP and prove forwarding actually delivers all 4 targets when unfiltered.
	sendPackets("198.18.0.2:9999")
	sendPackets("10.9.9.2:9999")
	sendPackets("198.18.2.2:9999")
	sendPackets("[2001:db8:1::2]:9999")
	time.Sleep(150 * time.Millisecond)

	verifyPhase("baseline_unfiltered", "", false)

	prebootRules := buildPrebootRules(net.ParseIP("203.0.113.50"), []net.IP{net.ParseIP("185.159.159.148")})
	verifyPhase("preboot", prebootRules, true)

	runtimeRules := buildRules(net.ParseIP("203.0.113.50"))
	verifyPhase("runtime", runtimeRules, true)
}

func TestNetNS_UDPHelper(t *testing.T) {
	target := os.Getenv("PVPN_UDP_HELPER_TARGET")
	if target == "" {
		return
	}
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatalf("resolve %s: %v", target, err)
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatalf("listen packet: %v", err)
	}
	defer pc.Close()
	for i := 0; i < 5; i++ {
		if _, err := pc.WriteTo([]byte("audit-probe"), raddr); err != nil {
			t.Fatalf("write %d to %s: %v", i, target, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
