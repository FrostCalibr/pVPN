package vpn

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// RouteManager handles VPN route setup and teardown using fwmark-based policy routing.
//
// How it works:
// 1. WireGuard device is configured with FwMark (set in wireguard.go)
//   - All encapsulated packets leaving WG get this mark automatically
//
// 2. ip rule: packets WITH fwmark -> use main table (normal routing to VPN server)
// 3. ip rule: packets WITHOUT fwmark -> use VPN table (route through tunnel)
// 4. VPN table has default route through pvpn0
//
// Flow: app packet -> no mark -> VPN table -> pvpn0 -> WG encrypts -> marks packet
//
//	-> main table -> real gateway -> VPN server
type routeOps struct {
	ruleAdd      func(*netlink.Rule) error
	ruleDel      func(*netlink.Rule) error
	routeAdd     func(*netlink.Route) error
	cleanupRules func()
	cleanupRoute func()
	snapshotLAN  func(int)
	ipv6Enabled  func() bool
}

func defaultRouteOps() routeOps {
	return routeOps{
		ruleAdd:      netlink.RuleAdd,
		ruleDel:      netlink.RuleDel,
		routeAdd:     netlink.RouteAdd,
		cleanupRules: cleanupRules,
		cleanupRoute: cleanupRoutes,
		snapshotLAN:  snapshotLANRoutes,
		ipv6Enabled:  isIPv6Enabled,
	}
}

func isIPv6Enabled() bool {
	data, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	if err != nil {
		// If /proc isn't readable or ipv6 sysctl doesn't exist, check whether
		// an AF_INET6 socket or route exists; assume enabled unless ENOENT.
		return !os.IsNotExist(err)
	}
	return strings.TrimSpace(string(data)) != "1"
}

type RouteManager struct {
	link     netlink.Link
	serverIP net.IP // WireGuard server endpoint IP (for the F-17 exception below)
	rules    []*netlink.Rule
	ops      routeOps

	// OnLog, when set, forwards operator-visible problems to the UI. Set
	// it directly after construction, as the stealth manager does.
	onLog func(string)
}

// SetOnLog routes user-visible route problems to the given sink.
func (rm *RouteManager) SetOnLog(f func(string)) { rm.onLog = f }

// NewRouteManager creates a route manager for the given VPN interface.
// serverIP is the VPN server's endpoint IP; it is exempted from the
// VPN policy table so the inbound WireGuard handshake reply is delivered
// to the local socket instead of being steered into the tunnel.
func NewRouteManager(link netlink.Link, serverIP net.IP) *RouteManager {
	return &RouteManager{link: link, serverIP: serverIP, ops: defaultRouteOps()}
}

// Up sets up fwmark-based policy routing.
//
// Rule priorities are chosen so that unmarked (app) traffic NEVER
// consults the main routing table. This is the mitigation for
// TunnelVision (CVE-2024-3661) and LocalNet/TunnelCrack (pVPN F-13 /
// F-14): if a rogue DHCP server (or any other attacker-controlled
// mechanism) injects a specific route into the main table, unmarked
// app traffic must not match it before reaching the VPN table.
//
// Order of evaluation (ascending priority):
//
//  1. 9999 — NOT fwmark → VPN_TABLE. Every unmarked packet (i.e. every
//     app packet, before WireGuard encapsulation) is steered into our
//     custom VPN table. VPN table contains only `default dev pvpn0`
//     (and a v6 blackhole), so the packet matches /0 and goes out the
//     tunnel interface. Main is never consulted, so a rogue /1..../32
//     route in main cannot win.
//
//  2. 10000 — fwmark → main. WireGuard-encapsulated packets (marked
//     with FWMark by the kernel WireGuard module) are looked up in
//     main as normal, so they can reach the VPN server via the real
//     NIC's default gateway.
//
// The pre-v0.2.1 config used `table main suppress_prefixlength 0` at
// a lower priority than the NOT-fwmark rule, which consulted main
// FIRST for unmarked packets and only suppressed /0 matches — any
// longer prefix (a TunnelVision-injected /24 for example) won and
// routed around the tunnel. The suppress rule is no longer used.
func (rm *RouteManager) Up() error {
	if rm.ops.ruleAdd == nil {
		rm.ops = defaultRouteOps()
	}

	// Clean up any stale rules/routes from a previous session
	rm.ops.cleanupRules()
	rm.ops.cleanupRoute()

	// Priorities must be between other services (e.g., Tailscale at ~5270)
	// and the default main/default tables (32766/32767).
	const basePriority = 9999

	// Rule 1 (pri 9999): All unmarked packets use the VPN routing table.
	// This catches every app packet BEFORE main is consulted, which is
	// what closes the TunnelVision / LocalNet leak class.
	vpnRule := netlink.NewRule()
	vpnRule.Invert = true
	vpnRule.Mark = FWMark
	vpnRule.Table = RouteTable
	vpnRule.Priority = basePriority
	if err := rm.ops.ruleAdd(vpnRule); err != nil {
		return fmt.Errorf("add VPN rule: %w", err)
	}
	rm.rules = append(rm.rules, vpnRule)

	// Rule 2 (pri 10000): Fwmarked packets (WireGuard encapsulated) use
	// main table. Ensures encrypted VPN traffic reaches the server via
	// the real interface.
	fwmarkRule := netlink.NewRule()
	fwmarkRule.Mark = FWMark
	fwmarkRule.Table = 254 // main table
	fwmarkRule.Priority = basePriority + 1
	if err := rm.ops.ruleAdd(fwmarkRule); err != nil {
		rm.Down()
		return fmt.Errorf("add fwmark rule: %w", err)
	}
	rm.rules = append(rm.rules, fwmarkRule)

	// IPv6 — route all unmarked IPv6 into VPN table (where it hits a
	// blackhole, since Proton tunnels are v4-only). Without this, v6
	// bypasses the VPN entirely via main's v6 default route.
	// Fail closed whenever IPv6 is enabled/supported on the kernel; only
	// tolerate EAFNOSUPPORT/EPROTONOSUPPORT or explicitly disabled IPv6.
	v6VpnRule := netlink.NewRule()
	v6VpnRule.Family = unix.AF_INET6
	v6VpnRule.Invert = true
	v6VpnRule.Mark = FWMark
	v6VpnRule.Table = RouteTable
	v6VpnRule.Priority = basePriority
	v6RuleAdded := false
	if err := rm.ops.ruleAdd(v6VpnRule); err != nil {
		unsupported := errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT)
		if !unsupported && rm.ops.ipv6Enabled() {
			rm.Down()
			return fmt.Errorf("add IPv6 policy rule (would leak IPv6): %w", err)
		}
		log.Printf("routes: IPv6 disabled/unsupported, skipping IPv6 policy rule: %v", err)
	} else {
		rm.rules = append(rm.rules, v6VpnRule)
		v6RuleAdded = true
	}

	// Add default route through VPN interface in our custom table
	_, allIPv4, _ := net.ParseCIDR("0.0.0.0/0")
	vpnRoute := &netlink.Route{
		LinkIndex: rm.link.Attrs().Index,
		Dst:       allIPv4,
		Table:     RouteTable,
		Scope:     netlink.SCOPE_LINK,
	}
	if err := rm.ops.routeAdd(vpnRoute); err != nil {
		rm.Down()
		return fmt.Errorf("add VPN default route: %w", err)
	}

	// F-17: throw route for the VPN server endpoint.
	//
	// Without this, a connect can complete every step and still never
	// hand shake, surfacing only as an opaque 15s Local Agent timeout
	// with rx stuck at 0.
	//
	// The kernel WireGuard module marks its outgoing encapsulated
	// packets, so they skip rule 9999 and reach the server via main.
	// The server's reply arrives unmarked. Delivery to the local
	// socket is fine on its own — the `local` table sits at rule
	// priority 0, ahead of 9999 — but strict reverse-path filtering
	// is not. fib_validate_source() resolves the packet's SOURCE (the
	// server IP) with mark 0, which matches rule 9999, lands in the
	// VPN table, and hits `default dev pvpn0`. That is not the
	// interface the packet arrived on, so the kernel drops it.
	//
	// We cause this ourselves: sysctlHardener sets
	// net.ipv4.conf.all.rp_filter=1 at connect time (see sysctl.go).
	// The kernel takes max(conf.all, conf.<dev>), and the values are
	// NOT ordered by strictness — 0 is off, 1 is strict, 2 is loose.
	// So max(1,2)=2 stays permissive and hides the bug on distros
	// that default interfaces to 2 (Arch, via systemd's
	// 50-default.conf), while max(1,0)=1 turns a previously working
	// machine strict and breaks it.
	//
	// A `throw` route makes the VPN-table lookup for the server IP
	// abort so the next rule (main) answers, putting the reverse path
	// back on the physical NIC. Verified in netns: src_valid_mark=1
	// and `suppress_prefixlength 0` both still drop the reply; only
	// this works.
	//
	// The F-13 TunnelVision mitigation is NARROWED, not untouched: this
	// deliberately pulls one /32 off the tunnel, so unmarked host traffic
	// addressed to the entry IP now goes out the physical NIC in the
	// clear. That is the minimum-width exception that can work, it is
	// already permitted by the kill switch (see `ip daddr %s accept` in
	// buildRules), and it is confirmed by test that every other
	// destination stays on pvpn0 even against /1 split-defaults injected
	// into main.
	if rm.serverIP != nil {
		if v4 := rm.serverIP.To4(); v4 != nil {
			throwRoute := &netlink.Route{
				Dst:   &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)},
				Table: RouteTable,
				Type:  unix.RTN_THROW,
			}
			if err := rm.ops.routeAdd(throwRoute); err != nil {
				msg := fmt.Sprintf("routes: server throw route add failed: %v (F-17: handshake will stall if rp_filter is strict)", err)
				log.Print(msg)
				if rm.onLog != nil {
					rm.onLog(msg)
				}
			}
		}
	}

	unreachableDefault := &netlink.Route{
		Dst:      allIPv4,
		Table:    RouteTable,
		Type:     unix.RTN_UNREACHABLE,
		Priority: unreachableBackstopMetric,
	}
	if err := rm.ops.routeAdd(unreachableDefault); err != nil {
		// Non-fatal: the real default is still installed so normal
		// operation works. Log loudly because the fail-closed
		// guarantee is now weakened — a future tunnel flap may leak.
		log.Printf("routes: unreachable v4 default backstop add failed: %v (F-16: forwarded traffic may leak if pvpn0 is torn down)", err)
	}

	// Blackhole IPv6 in the VPN table — Proton tunnels are IPv4-only.
	// If v6VpnRule steers unmarked IPv6 into table 51820 without a blackhole
	// route, Linux policy routing falls through to main and leaks IPv6.
	if v6RuleAdded {
		_, allIPv6, _ := net.ParseCIDR("::/0")
		v6Blackhole := &netlink.Route{
			Dst:   allIPv6,
			Table: RouteTable,
			Type:  unix.RTN_BLACKHOLE,
		}
		if err := rm.ops.routeAdd(v6Blackhole); err != nil && !errors.Is(err, unix.EEXIST) {
			rm.Down()
			return fmt.Errorf("add IPv6 blackhole route (would leak IPv6): %w", err)
		}
	}

	rm.ops.snapshotLAN(rm.link.Attrs().Index)

	return nil
}

// snapshotLANRoutes copies every non-default route from the main
// routing table into the VPN table, skipping routes that would point
// back into our own tunnel interface. Errors are logged and swallowed —
// a partial snapshot is still better than failing the whole connect.
//
// Kernel-installed routes in main carry Protocol=RTPROT_KERNEL, which
// the netlink API refuses to accept on RTM_NEWROUTE from userspace.
// We rewrite the clone's Protocol to RTPROT_BOOT (the default for
// `ip route add` without an explicit proto), and zero out the kernel
// metric/flags fields so the kernel doesn't misinterpret them.
func snapshotLANRoutes(tunnelIfIndex int) {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: 254}, netlink.RT_FILTER_TABLE)
	if err != nil {
		log.Printf("routes: snapshot main table: %v (LAN access may not work)", err)
		return
	}
	log.Printf("routes: snapshot listing %d routes from main table", len(routes))
	copied := 0
	for _, r := range routes {
		// Skip default routes — the VPN table's own default (pvpn0)
		// is the one we want unmarked traffic to use.
		if r.Dst == nil || (r.Dst.IP.Equal(net.IPv4zero) && r.Dst.Mask != nil && net.IP(r.Dst.Mask).Equal(net.IPv4zero)) {
			continue
		}
		// Skip anything already pointing at our tunnel interface.
		if r.LinkIndex == tunnelIfIndex {
			continue
		}
		// Clone the route into the VPN table. Rewrite Protocol from
		// RTPROT_KERNEL (which netlink refuses from userspace) to
		// RTPROT_BOOT so the add succeeds.
		cloned := r
		cloned.Table = RouteTable
		if cloned.Protocol == unix.RTPROT_KERNEL {
			cloned.Protocol = unix.RTPROT_BOOT
		}
		if err := netlink.RouteAdd(&cloned); err != nil {
			// Duplicate / already-exists / no-link errors are expected
			// on reconnect paths where the snapshot already happened;
			// log only at a low noise level.
			log.Printf("routes: snapshot copy %v → VPN table: %v (skipping)", r.Dst, err)
			continue
		}
		copied++
		log.Printf("routes: snapshot copied %v dev-idx=%d → VPN table", r.Dst, r.LinkIndex)
	}
	log.Printf("routes: snapshot done (%d routes copied to VPN table)", copied)
}

// RefreshLANSnapshot re-runs the LAN snapshot into the VPN routing
// table. Needed because when the physical NIC goes down (cable pull,
// WiFi switch, NetworkManager reconfig), the kernel automatically
// purges every route pointing at that interface from *every* table —
// including the snapshot we stuffed into the VPN table at connect
// time. When the NIC comes back up, the kernel re-installs routes
// into main only, not into our custom table, so LAN access stays
// broken until the next full reconnect. Calling this method from the
// network-change handler (even when the handshake is still healthy
// and no reconnect is needed) keeps LAN reachability intact across
// link flaps without touching the tunnel itself.
//
// The underlying snapshotLANRoutes is idempotent: RouteAdd on a
// duplicate returns "file exists" and is swallowed with a skip log.
func (rm *RouteManager) RefreshLANSnapshot() {
	if rm == nil || rm.link == nil {
		return
	}
	snapshotLANRoutes(rm.link.Attrs().Index)
}

// Down removes all VPN routes and rules.
func (rm *RouteManager) Down() error {
	if rm.ops.ruleDel == nil {
		rm.ops = defaultRouteOps()
	}
	var firstErr error

	// Remove ip rules
	for _, rule := range rm.rules {
		if err := rm.ops.ruleDel(rule); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("delete rule: %w", err)
		}
	}
	rm.rules = nil

	// Remove every route in the VPN table (default, v6 blackhole,
	// and the F-13 LAN snapshot copies).
	rm.ops.cleanupRoute()

	return firstErr
}
