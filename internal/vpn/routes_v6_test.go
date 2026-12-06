package vpn

import (
	"fmt"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func dummyTestLink() netlink.Link {
	la := netlink.NewLinkAttrs()
	la.Name = InterfaceName
	la.Index = 42
	return &netlink.Dummy{LinkAttrs: la}
}

func TestRouteManager_IPv6PolicyRuleFailureFailsClosed(t *testing.T) {
	var deleted []*netlink.Rule
	cleanedRoutes := false

	rm := &RouteManager{
		link:     dummyTestLink(),
		serverIP: net.ParseIP("198.51.100.1"),
		ops: routeOps{
			ruleAdd: func(r *netlink.Rule) error {
				if r.Family == unix.AF_INET6 {
					return unix.EPERM
				}
				return nil
			},
			ruleDel:      func(r *netlink.Rule) error { deleted = append(deleted, r); return nil },
			routeAdd:     func(*netlink.Route) error { return nil },
			cleanupRules: func() {},
			cleanupRoute: func() { cleanedRoutes = true },
			snapshotLAN:  func(int) {},
			ipv6Enabled:  func() bool { return true },
		},
	}

	if err := rm.Up(); err == nil {
		t.Fatal("R-3 regression: RouteManager.Up succeeded when IPv6 policy rule failed on IPv6-enabled host")
	}
	if len(deleted) != 2 || !cleanedRoutes {
		t.Fatalf("expected rollback of 2 IPv4 rules + routes on failure, deleted=%d cleanedRoutes=%v", len(deleted), cleanedRoutes)
	}
}

func TestRouteManager_IPv6BlackholeFailureFailsClosed(t *testing.T) {
	var deleted []*netlink.Rule
	rm := &RouteManager{
		link:     dummyTestLink(),
		serverIP: net.ParseIP("198.51.100.1"),
		ops: routeOps{
			ruleAdd: func(*netlink.Rule) error { return nil },
			ruleDel: func(r *netlink.Rule) error { deleted = append(deleted, r); return nil },
			routeAdd: func(r *netlink.Route) error {
				if r.Type == unix.RTN_BLACKHOLE {
					return fmt.Errorf("injected blackhole failure")
				}
				return nil
			},
			cleanupRules: func() {},
			cleanupRoute: func() {},
			snapshotLAN:  func(int) {},
			ipv6Enabled:  func() bool { return true },
		},
	}

	if err := rm.Up(); err == nil {
		t.Fatal("R-3 regression: RouteManager.Up succeeded when IPv6 blackhole route failed")
	}
	if len(deleted) != 3 {
		t.Fatalf("expected rollback of 3 rules (including v6 rule), got %d", len(deleted))
	}
}

func TestRouteManager_IPv6UnsupportedTolerated(t *testing.T) {
	rm := &RouteManager{
		link:     dummyTestLink(),
		serverIP: net.ParseIP("198.51.100.1"),
		ops: routeOps{
			ruleAdd: func(r *netlink.Rule) error {
				if r.Family == unix.AF_INET6 {
					return unix.EAFNOSUPPORT
				}
				return nil
			},
			ruleDel:      func(*netlink.Rule) error { return nil },
			routeAdd:     func(*netlink.Route) error { return nil },
			cleanupRules: func() {},
			cleanupRoute: func() {},
			snapshotLAN:  func(int) {},
			ipv6Enabled:  func() bool { return true },
		},
	}

	if err := rm.Up(); err != nil {
		t.Fatalf("expected EAFNOSUPPORT on v6 rule to be tolerated when kernel lacks IPv6: %v", err)
	}
}
