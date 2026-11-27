package netcfg

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestRequestValidate(t *testing.T) {
	ok := Request{Dev: "xray0", MTU: 1500, Session: "/user.slice/user-1000.slice/user@1000.service/app.slice/bpb-session-1-1.scope", SessionUID: 65534, PID: 1}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := []Request{
		{Dev: "", MTU: 1500, Session: ok.Session, SessionUID: 65534},
		{Dev: "eth0", MTU: 1500, Session: ok.Session, SessionUID: 65534},
		{Dev: "xray0", MTU: 100, Session: ok.Session, SessionUID: 65534},
		{Dev: "xray0", MTU: 1500, Session: "a", SessionUID: 65534},
		{Dev: "xray0", MTU: 1500, Session: "/a/../b", SessionUID: 65534},
		{Dev: "xray0", MTU: 1500, Session: "/user.slice/foreign.scope", SessionUID: 65534},
		{Dev: "xray0", MTU: 1500, Session: ok.Session, SessionUID: 65534, PerApp: "sometimes"},
		{Dev: "xray0", MTU: 1500, Session: ok.Session, SessionUID: 65534, Apps: []string{"bad path"}},
		{Dev: "xray0", MTU: 1500, Session: ok.Session, SessionUID: -1},
	}
	for i, c := range cases {
		if err := c.Validate(); err == nil {
			t.Fatalf("case %d was accepted: %+v", i, c)
		}
	}
}

func TestRuleSpecsBypassMode(t *testing.T) {
	rules, err := ruleSpecs("exclude", MarkBypass, true, 65534, nil)
	if err != nil {
		t.Fatal(err)
	}
	var tunnel, mark, linkLocal int
	for _, r := range rules {
		if r.Protocol != RuleProtocol {
			t.Fatalf("rule %+v has no BPB protocol", r)
		}
		switch r.Priority {
		case PriorityTunnel:
			tunnel++
		case PriorityMark:
			mark++
			if r.Mark != MarkBypass || r.Table != unix.RT_TABLE_MAIN {
				t.Fatalf("mark rule = %+v", r)
			}
		case PriorityLinkLocal:
			linkLocal++
		}
	}
	if tunnel != 2 || mark != 2 || linkLocal != 5 {
		t.Fatalf("rules: tunnel=%d mark=%d linkLocal=%d", tunnel, mark, linkLocal)
	}
}

func TestRuleSpecsIncludeMode(t *testing.T) {
	rules, err := ruleSpecs("include", MarkOnly, true, 65534, nil)
	if err != nil {
		t.Fatal(err)
	}
	var mark, tunnel int
	for _, r := range rules {
		switch r.Priority {
		case PriorityTunnel:
			tunnel++
		case PriorityMark:
			mark++
			if r.Mark != MarkOnly || r.Table != TableID {
				t.Fatalf("mark rule = %+v", r)
			}
		}
	}
	if mark != 2 || tunnel != 0 {
		t.Fatalf("include rules: mark=%d tunnel=%d", mark, tunnel)
	}
}

func TestRuleSpecsIPv4Only(t *testing.T) {
	rules, _ := ruleSpecs("off", MarkBypass, false, 65534, nil)
	for _, r := range rules {
		if r.Family != unix.AF_INET {
			t.Fatalf("IPv6 rule without IPv6: %+v", r)
		}
	}
}

func TestLANRuleSpecsStayNarrow(t *testing.T) {
	lan := []*net.IPNet{
		mustCIDR(t, "192.168.1.0/24"),
		mustCIDR(t, "2001:db8:1::/64"),
	}
	rules, err := ruleSpecs("exclude", MarkBypass, true, 65534, lan)
	if err != nil {
		t.Fatal(err)
	}
	var v4, v6 int
	for _, r := range rules {
		if r.Priority != PriorityLAN {
			continue
		}
		if r.Protocol != RuleProtocol || r.Table != unix.RT_TABLE_MAIN || r.Dst == nil {
			t.Fatalf("LAN rule = %+v", r)
		}
		if r.Mark != 0 || r.UIDRange != nil {
			t.Fatalf("LAN rule carries a selector: %+v", r)
		}
		ones, bits := r.Dst.Mask.Size()
		if ones <= 0 || ones >= bits {
			t.Fatalf("LAN rule has a default or host prefix: %+v", r)
		}
		switch r.Family {
		case unix.AF_INET:
			v4++
		case unix.AF_INET6:
			v6++
		default:
			t.Fatalf("LAN rule family %d", r.Family)
		}
	}
	if v4 != 1 || v6 != 1 {
		t.Fatalf("LAN rules: v4=%d v6=%d", v4, v6)
	}
	if !(PriorityLAN < PrioritySession && PrioritySession < PriorityLinkLocal &&
		PriorityLinkLocal < PriorityMark && PriorityMark < PriorityTunnel &&
		PriorityTunnel < PriorityBlock) {
		t.Fatalf("priority order is not LAN < session < link-local < mark < tunnel < block")
	}
	// A disabled IPv6 stack must not get an IPv6 bypass rule.
	rules, _ = ruleSpecs("off", MarkBypass, false, 65534, lan)
	for _, r := range rules {
		if r.Family != unix.AF_INET {
			t.Fatalf("IPv6 rule without IPv6: %+v", r)
		}
	}
}

func TestOnLinkDsts(t *testing.T) {
	tunIndex := 7
	viaGateway := net.ParseIP("192.168.1.1")
	routes := []netlink.Route{
		{Dst: mustCIDR(t, "192.168.1.0/24"), LinkIndex: 2, Scope: netlink.SCOPE_LINK},
		{Dst: mustCIDR(t, "192.168.1.0/24"), LinkIndex: 2, Scope: netlink.SCOPE_LINK},
		{Dst: mustCIDR(t, "0.0.0.0/0"), LinkIndex: 2, Scope: netlink.SCOPE_UNIVERSE},
		{Dst: mustCIDR(t, "10.10.14.0/30"), LinkIndex: tunIndex, Scope: netlink.SCOPE_LINK},
		{Dst: mustCIDR(t, "203.0.113.9/32"), LinkIndex: 2, Scope: netlink.SCOPE_LINK, Gw: viaGateway},
		{Dst: mustCIDR(t, "198.51.100.0/24"), LinkIndex: 2, Scope: netlink.SCOPE_UNIVERSE, Gw: viaGateway},
		// An admin static route is not a connected route and must not bypass.
		{Dst: mustCIDR(t, "198.51.100.0/24"), LinkIndex: 2, Scope: netlink.SCOPE_UNIVERSE, Protocol: unix.RTPROT_STATIC},
		{Dst: mustCIDR(t, "169.254.0.0/16"), LinkIndex: 2, Scope: netlink.SCOPE_LINK},
		{Dst: mustCIDR(t, "224.0.0.0/4"), LinkIndex: 2, Scope: netlink.SCOPE_LINK},
		{Dst: mustCIDR(t, "127.0.0.0/8"), LinkIndex: 1, Scope: netlink.SCOPE_LINK},
		// A connected subnet on an interface without the default route (a
		// container bridge or another VPN) must not bypass the tunnel.
		{Dst: mustCIDR(t, "10.20.0.0/24"), LinkIndex: 3, Scope: netlink.SCOPE_LINK, Protocol: unix.RTPROT_KERNEL},
		{Dst: mustCIDR(t, "10.30.0.0/24"), LinkIndex: 4, Protocol: unix.RTPROT_KERNEL},
		// IPv6 connected routes are kernel routes without link scope.
		{Dst: mustCIDR(t, "2001:db8:1::/64"), LinkIndex: 2, Protocol: unix.RTPROT_KERNEL},
		{Dst: mustCIDR(t, "fd66:b9b:10:14::/126"), LinkIndex: tunIndex, Protocol: unix.RTPROT_KERNEL},
	}
	dsts := onLinkDsts(routes, tunIndex)
	_, tun4, err := net.ParseCIDR(TunIPv4)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, dst := range dsts {
		got = append(got, dst.String())
		if dst.Contains(net.ParseIP(TunDNS)) {
			t.Fatalf("the LAN bypass contains the tunnel DNS address: %s", dst)
		}
		if dst.Contains(tun4.IP) {
			t.Fatalf("the LAN bypass contains the tunnel address: %s", dst)
		}
	}
	want := []string{"192.168.1.0/24", "2001:db8:1::/64"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("onLinkDsts = %v, want %v", got, want)
	}
}

func mustCIDR(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestMatchesDesktopApp(t *testing.T) {
	yes := [][2]string{
		{"app-org.mozilla.firefox-1769290.scope", "org.mozilla.firefox.desktop"},
		{"app-gnome-firefox\\x2dvpn\\x2dclient-4579.scope", "firefox-vpn-client.desktop"},
		{"app-flatpak-org.telegram.desktop-2800443922.scope", "org.telegram.desktop.desktop"},
		{"app-org.chromium.Chromium-1799061.scope", "org.chromium.Chromium.desktop"},
		{"app-gnome-xdm\\x2dapp-4536.scope", "xdm-app.desktop"},
	}
	for _, pair := range yes {
		if !matchesDesktopApp(pair[0], pair[1]) {
			t.Fatalf("%q should match %q", pair[0], pair[1])
		}
	}
	no := [][2]string{
		{"app-org.mozilla.firefox-1769290.scope", "org.mozilla.firefoxes.desktop"},
		{"session-2.scope", "org.mozilla.firefox.desktop"},
		{"app-gnome-firefox-1.scope", "libreoffice.desktop"},
	}
	for _, pair := range no {
		if matchesDesktopApp(pair[0], pair[1]) {
			t.Fatalf("%q should not match %q", pair[0], pair[1])
		}
	}
}

func TestResolveAppsIn(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "user.slice", "user-1000.slice", "user@1000.service", "app.slice")
	for _, dir := range []string{
		"app-org.mozilla.firefox-123.scope",
		"app-gnome-firefox\\x2dvpn\\x2dclient-5.scope",
		"app-flatpak-org.telegram.desktop-9.scope",
		"app-gnome-other-7.scope",
	} {
		if err := os.MkdirAll(filepath.Join(base, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	paths, unresolved := resolveAppsIn(root, 1000, []string{
		"org.mozilla.firefox.desktop",
		"firefox-vpn-client.desktop",
		"org.telegram.desktop.desktop",
		"missing.desktop",
	})
	if len(paths) != 3 {
		t.Fatalf("paths = %v", paths)
	}
	if len(unresolved) != 1 || unresolved[0] != "missing.desktop" {
		t.Fatalf("unresolved = %v", unresolved)
	}
}

func TestResolveAppsInCgroupPath(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "user.slice", "user-1000.slice", "scope")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	paths, unresolved := resolveAppsIn(root, 1000, []string{"/user.slice/user-1000.slice/scope"})
	if len(paths) != 1 || len(unresolved) != 0 {
		t.Fatalf("paths=%v unresolved=%v", paths, unresolved)
	}
}

func TestValidateAppCgroupRejectsParents(t *testing.T) {
	base := systemdUserAppSlice(t)
	if base == "" {
		t.Skip("no systemd user app slice")
	}
	session := filepath.Join(base, "bpb-session-test.scope")
	app := filepath.Join(base, "app-test.scope")
	for _, dir := range []string{session, app} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(dir)
	}
	rel := func(path string) string {
		r, err := filepath.Rel(CgroupRoot, path)
		if err != nil {
			t.Fatal(err)
		}
		return "/" + filepath.ToSlash(r)
	}
	if err := ValidateAppCgroup(os.Getuid(), rel(app), rel(session)); err != nil {
		t.Fatalf("a sibling app scope was rejected: %v", err)
	}
	for _, path := range []string{
		rel(session),
		"/user.slice",
		"/user.slice/user-1000.slice",
		"/user.slice/user-1000.slice/user@1000.service",
		"/user.slice/user-1000.slice/user@1000.service/app.slice",
	} {
		if err := ValidateAppCgroup(os.Getuid(), path, rel(session)); err == nil {
			t.Fatalf("%s was accepted", path)
		}
	}
}

func TestCreateSessionScope(t *testing.T) {
	if systemdUserAppSlice(t) == "" {
		t.Skip("no systemd user app slice")
	}
	scope, err := CreateSessionScope(os.Getuid())
	if err != nil {
		t.Skipf("create scope: %v", err)
	}
	defer RemoveSessionScope(scope)
	base := filepath.Base(scope)
	if !strings.HasPrefix(base, SessionPrefix) || filepath.Ext(base) != ".scope" {
		t.Fatalf("scope = %q", scope)
	}
	if fi, err := os.Stat(CgroupRoot + scope); err != nil || !fi.IsDir() {
		t.Fatalf("scope directory: %v", err)
	}
}

func TestNftQuote(t *testing.T) {
	if got := nftQuote(`app-gnome-firefox\x2dvpn "x"`); got != `app-gnome-firefox\\x2dvpn \"x\"` {
		t.Fatalf("nftQuote = %q", got)
	}
}

func TestMarks(t *testing.T) {
	tun := &Tunnel{session: "/session", appPath: []string{"/app"}, mode: "off"}
	if got := tun.marks(); len(got) != 1 || got[0] != "/session" {
		t.Fatalf("off marks = %v", got)
	}
	tun.mode = "exclude"
	if got := tun.marks(); len(got) != 2 {
		t.Fatalf("exclude marks = %v", got)
	}
	tun.mode = "include"
	if got := tun.marks(); len(got) != 1 || got[0] != "/app" {
		t.Fatalf("include marks = %v", got)
	}
}

func systemdUserAppSlice(t *testing.T) string {
	t.Helper()
	uid := os.Getuid()
	base := filepath.Join(CgroupRoot, "user.slice", fmt.Sprintf("user-%d.slice", uid), fmt.Sprintf("user@%d.service", uid), "app.slice")
	if fi, err := os.Stat(base); err != nil || !fi.IsDir() {
		return ""
	}
	return base
}
