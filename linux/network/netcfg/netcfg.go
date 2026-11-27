// Package netcfg creates and removes the BPB tunnel without touching any host
// configuration it did not add.
//
// It owns one TUN device, one policy-routing table, a small set of ip rules and
// one nftables table. The session's dedicated uid has a rule to the main table,
// so its outbound sockets never enter the tunnel. Every object is removed by
// Tunnel.Close. The caller holds a process lock, so a crashed run can be
// cleaned before the next one starts.
package netcfg

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// TableID is the policy table the tunnel default route lives in. It is not
	// the main table, so no host route is replaced.
	TableID = 51900

	// Rule priorities. Lower runs first. They must sit below the main table's
	// rule (32766): a lookup that finds a route there would otherwise win
	// before the tunnel rule is reached.
	PriorityLAN       = 11998
	PrioritySession   = 11999
	PriorityLinkLocal = 12000
	PriorityMark      = 12001
	PriorityTunnel    = 12002
	PriorityBlock     = 12003

	// Marks are unusual on purpose, so they do not collide with other VPN tools.
	MarkBypass = 0x6270
	MarkOnly   = 0x6271

	// RuleProtocol marks every policy rule BPB owns. A rule with any other
	// protocol belongs to another tool and must never be removed.
	RuleProtocol = 99

	// Addresses match the Android VpnService builder.
	TunIPv4 = "10.10.14.1/30"
	TunIPv6 = "fd66:b9b:10:14::1/126"

	// SessionPrefix names the dedicated, supervisor-created session cgroup.
	SessionPrefix = "bpb-session-"

	// LinkAlias marks a TUN device created by BPB. Cleanup deletes only links
	// that carry it, so another VPN's xray0 is never removed.
	LinkAlias = "bpb-net"

	devTun = "/dev/net/tun"
)

var (
	devName = regexp.MustCompile(`^[A-Za-z0-9_]{1,15}$`)
	// systemd escapes dashes as \x2d in scope names, so a backslash is valid.
	cgPath = regexp.MustCompile(`^(/[A-Za-z0-9_.@:+\\-]+)+$`)
)

// Request is one tunnel setup. The session sends Dev, MTU, PID, PerApp and
// Apps. Session is filled by the supervisor from the cgroup it created, never
// from the session.
type Request struct {
	Dev        string   `json:"dev"`
	MTU        int      `json:"mtu"`
	Session    string   `json:"session"`
	SessionUID int      `json:"sessionUid"`
	PID        int      `json:"pid"`
	PerApp     string   `json:"perApp"`
	Apps       []string `json:"apps"` // cgroup paths, resolved by the supervisor
}

// Validate checks everything that does not need the kernel. The supervisor
// checks the caller's identity and the cgroup ownership before calling Setup.
func (r Request) Validate() error {
	if !devName.MatchString(r.Dev) {
		return fmt.Errorf("invalid tunnel name %q", r.Dev)
	}
	if !strings.HasPrefix(r.Dev, "xray") && !strings.HasPrefix(r.Dev, "bpb") {
		return fmt.Errorf("tunnel name %q must start with xray or bpb", r.Dev)
	}
	if r.MTU < 576 || r.MTU > 9000 {
		return fmt.Errorf("MTU %d is outside 576..9000", r.MTU)
	}
	if !cgPath.MatchString(r.Session) || filepath.Clean(r.Session) != r.Session {
		return fmt.Errorf("invalid session cgroup %q", r.Session)
	}
	base := filepath.Base(r.Session)
	if !strings.HasPrefix(base, SessionPrefix) || !strings.HasSuffix(base, ".scope") {
		return fmt.Errorf("session cgroup %q is not a BPB session scope", r.Session)
	}
	if r.SessionUID < 0 {
		return fmt.Errorf("invalid session uid %d", r.SessionUID)
	}
	// 0 means no uid bypass rule. The supervisor always sets the dedicated
	// session uid; tests use 0 when the namespace cannot map that uid.
	switch r.PerApp {
	case "", "off", "include", "exclude":
	default:
		return fmt.Errorf("invalid per-app mode %q", r.PerApp)
	}
	for _, app := range r.Apps {
		if !cgPath.MatchString(app) || filepath.Clean(app) != app {
			return fmt.Errorf("invalid app cgroup %q", app)
		}
	}
	return nil
}

// Tunnel is one live setup. Close removes everything Setup added.
type Tunnel struct {
	dev        string
	link       netlink.Link
	file       *os.File
	sent       bool
	routes     []*netlink.Route
	rules      []*netlink.Rule
	addrs      []*netlink.Addr
	nft        bool
	ipv6       bool
	appPath    []string
	session    string
	sessionUID int
	mark       uint32
	mode       string
	dnsIface   string
	dnsSet     bool
	dnsMode    string
	dnsErr     error
}

// Setup creates and configures the tunnel. On error it has already rolled back
// everything it applied.
func Setup(req Request) (t *Tunnel, err error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if _, err := netlink.LinkByName(req.Dev); err == nil {
		return nil, fmt.Errorf("interface %s already exists", req.Dev)
	}

	tun := &Tunnel{dev: req.Dev, mode: req.PerApp, appPath: req.Apps, session: req.Session, sessionUID: req.SessionUID, mark: markFor(req.PerApp)}
	t = tun
	defer func() {
		if err != nil {
			_ = tun.Close()
			t = nil
		}
	}()

	f, err := openTUN(req.Dev)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", req.Dev, err)
	}
	t.file = f

	link, err := netlink.LinkByName(req.Dev)
	if err != nil {
		return nil, fmt.Errorf("find %s: %w", req.Dev, err)
	}
	t.link = link
	if err := netlink.LinkSetAlias(link, LinkAlias); err != nil {
		return nil, fmt.Errorf("mark %s as a BPB device: %w", req.Dev, err)
	}

	if err := netlink.LinkSetMTU(link, req.MTU); err != nil {
		return nil, fmt.Errorf("set MTU: %w", err)
	}
	a4, err := netlink.ParseAddr(TunIPv4)
	if err != nil {
		return nil, err
	}
	if err := netlink.AddrAdd(link, a4); err != nil {
		return nil, fmt.Errorf("add %s: %w", TunIPv4, err)
	}
	t.addrs = append(t.addrs, a4)

	if ipv6Enabled() {
		a6, err := netlink.ParseAddr(TunIPv6)
		if err != nil {
			return nil, err
		}
		a6.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(link, a6); err != nil {
			return nil, fmt.Errorf("add %s: %w", TunIPv6, err)
		}
		t.addrs = append(t.addrs, a6)
		t.ipv6 = true
	}

	if err := linkUp(link); err != nil {
		return nil, err
	}
	if err := relaxRPFilter(req.Dev); err != nil {
		return nil, err
	}
	if err := t.addRoutes(); err != nil {
		return nil, err
	}
	if err := t.addRules(); err != nil {
		return nil, err
	}
	markCgroups := t.marks()
	if err := applyNFT(markCgroups, t.mark); err != nil {
		return nil, err
	}
	t.nft = true
	// A resolver that will not take the takeover must not block the tunnel: the
	// traffic is still routed, and the caller reports that DNS is uncaptured.
	if _, err := t.CaptureSystemDNS(); err != nil {
		t.dnsErr = err
	}
	return t, nil
}

func markFor(mode string) uint32 {
	if mode == "include" {
		return MarkOnly
	}
	return MarkBypass
}

// marks returns the cgroups whose output is marked. Bypass marks the session
// plus excluded apps. Include marks only the selected apps; everything else
// stays on the main table. Off mode must ignore any stale app list.
func (t *Tunnel) marks() []string {
	var apps []string
	switch t.mode {
	case "include":
		apps = append(apps, t.appPath...)
	case "exclude":
		apps = append(apps, t.session)
		apps = append(apps, t.appPath...)
	default:
		apps = append(apps, t.session)
	}

	seen := map[string]bool{}
	var out []string
	for _, app := range apps {
		if app == "" || seen[app] {
			continue
		}
		seen[app] = true
		out = append(out, app)
	}
	return out
}

// FD is the tunnel descriptor to send to the session. It stays open until
// Close unless CloseAfterSend is called.
func (t *Tunnel) FD() int { return int(t.file.Fd()) }

// IPV6 reports whether an IPv6 address and default route were installed.
func (t *Tunnel) IPV6() bool { return t.ipv6 }

// CloseAfterSend closes the helper's copy after the descriptor was sent. The
// session keeps the device alive; the link disappears when its copy closes.
func (t *Tunnel) CloseAfterSend() error {
	if t.file == nil {
		return nil
	}
	err := t.file.Close()
	t.file = nil
	t.sent = true
	return err
}

// Close rolls back in reverse order. Errors are joined, but every step runs.
func (t *Tunnel) Close() error {
	var errs []error
	if err := t.revertSystemDNS(); err != nil {
		errs = append(errs, err)
	}
	if t.nft {
		if err := deleteNFT(); err != nil {
			errs = append(errs, err)
		}
		t.nft = false
	}
	for i := len(t.rules) - 1; i >= 0; i-- {
		if err := netlink.RuleDel(t.rules[i]); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("delete rule: %w", err))
		}
	}
	t.rules = nil
	for i := len(t.routes) - 1; i >= 0; i-- {
		if err := netlink.RouteDel(t.routes[i]); err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, fmt.Errorf("delete route: %w", err))
		}
	}
	t.routes = nil
	if t.link != nil {
		if err := netlink.LinkDel(t.link); err != nil && !errors.Is(err, unix.ENODEV) {
			errs = append(errs, fmt.Errorf("delete %s: %w", t.dev, err))
		}
		t.link = nil
	}
	if t.file != nil {
		errs = append(errs, t.file.Close())
		t.file = nil
	}
	return errors.Join(errs...)
}

// onLinkRoutes returns the directly connected subnets of the physical links.
// The tunnel's own subnet is excluded, so TunDNS and the tunnel address keep
// using the tunnel table.
func onLinkRoutes(devIndex int) ([]*net.IPNet, error) {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, fmt.Errorf("list main routes: %w", err)
	}
	return onLinkDsts(routes, devIndex), nil
}

// onLinkDsts keeps the connected subnets of the uplink that carries the main
// default route. Replies to LAN clients arrive there, while other interfaces,
// other VPNs, admin routes and the tunnel device keep the tunnel policy. IPv6
// connected routes carry no link scope, so a kernel-created route also
// qualifies.
func onLinkDsts(routes []netlink.Route, devIndex int) []*net.IPNet {
	uplinks := map[int]bool{}
	for i := range routes {
		r := &routes[i]
		if r.Dst == nil {
			uplinks[r.LinkIndex] = true
			continue
		}
		if ones, _ := r.Dst.Mask.Size(); ones == 0 {
			uplinks[r.LinkIndex] = true
		}
	}
	seen := map[string]bool{}
	var out []*net.IPNet
	for i := range routes {
		r := &routes[i]
		if r.Dst == nil || r.LinkIndex == devIndex || !uplinks[r.LinkIndex] || r.Gw != nil {
			continue
		}
		if r.Scope != netlink.SCOPE_LINK && r.Protocol != unix.RTPROT_KERNEL {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		if ones <= 0 || ones == bits || r.Dst.IP.IsLoopback() || r.Dst.IP.IsUnspecified() {
			continue
		}
		if r.Dst.IP.IsLinkLocalUnicast() || r.Dst.IP.IsLinkLocalMulticast() || r.Dst.IP.IsMulticast() {
			continue
		}
		key := r.Dst.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		dst := *r.Dst
		out = append(out, &dst)
	}
	return out
}

func openTUN(name string) (*os.File, error) {
	fd, err := unix.Open(devTun, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), devTun), nil
}

func ipv6Enabled() bool {
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	return err == nil && strings.TrimSpace(string(b)) == "0"
}

func linkUp(link netlink.Link) error {
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring %s up: %w", link.Attrs().Name, err)
	}
	return nil
}

// relaxRPFilter disables reverse-path filtering on the tunnel only. Packets
// Xray writes into the TUN carry remote source addresses; strict rp_filter
// would drop them because their reverse route is the physical link.
func relaxRPFilter(name string) error {
	path := "/proc/sys/net/ipv4/conf/" + name + "/rp_filter"
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if strings.TrimSpace(string(b)) == "0" {
		return nil
	}
	if err := os.WriteFile(path, []byte("0\n"), 0o644); err != nil {
		return fmt.Errorf("disable rp_filter on %s: %w", name, err)
	}
	return nil
}

func (t *Tunnel) addRoutes() error {
	idx := t.link.Attrs().Index
	r4 := &netlink.Route{
		LinkIndex: idx, Table: TableID, Protocol: unix.RTPROT_STATIC, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
	}
	if err := netlink.RouteAdd(r4); err != nil {
		return fmt.Errorf("add IPv4 default route: %w", err)
	}
	t.routes = append(t.routes, r4)
	if !t.ipv6 {
		return nil
	}
	r6 := &netlink.Route{
		LinkIndex: idx, Table: TableID, Family: unix.AF_INET6,
		Protocol: unix.RTPROT_STATIC, Scope: netlink.SCOPE_UNIVERSE,
		Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	}
	if err := netlink.RouteAdd(r6); err != nil {
		return fmt.Errorf("add IPv6 default route: %w", err)
	}
	t.routes = append(t.routes, r6)
	return nil
}

func (t *Tunnel) addRules() error {
	lan, err := onLinkRoutes(t.link.Attrs().Index)
	if err != nil {
		return err
	}
	specs, err := ruleSpecs(t.mode, t.mark, t.ipv6, t.sessionUID, lan)
	if err != nil {
		return err
	}
	for _, r := range specs {
		if err := netlink.RuleAdd(r); err != nil {
			return fmt.Errorf("add rule %d: %w", r.Priority, err)
		}
		t.rules = append(t.rules, r)
	}
	return nil
}

func ruleSpecs(mode string, mark uint32, ipv6 bool, sessionUID int, lanDsts []*net.IPNet) ([]*netlink.Rule, error) {
	mask := uint32(0xffffffff)
	mainTable := unix.RT_TABLE_MAIN
	var rules []*netlink.Rule
	add := func(family, prio, table int, m uint32, dst string) error {
		r := netlink.NewRule()
		r.Family = family
		r.Priority = prio
		r.Table = table
		r.Protocol = RuleProtocol
		if m != 0 {
			r.Mark = m
			r.Mask = &mask
		}
		if dst != "" {
			_, n, err := net.ParseCIDR(dst)
			if err != nil {
				return err
			}
			r.Dst = n
		}
		rules = append(rules, r)
		return nil
	}
	addUID := func(family, uid int) {
		if uid < 0 {
			return
		}
		r := netlink.NewRule()
		r.Family = family
		r.Priority = PrioritySession
		r.Table = mainTable
		r.Protocol = RuleProtocol
		r.UIDRange = &netlink.RuleUIDRange{Start: uint32(uid), End: uint32(uid)}
		rules = append(rules, r)
	}

	// The session runs as a dedicated nonroot uid. A uid rule is evaluated
	// before the route lookup, so the session's outbound sockets use the main
	// table and never loop back into the tun. The kernel rejects uid 0 in a
	// range, so root is not added.
	if sessionUID > 0 {
		addUID(unix.AF_INET, sessionUID)
		if ipv6 {
			addUID(unix.AF_INET6, sessionUID)
		}
	}

	// Directly connected subnets stay on the physical link: a reply to a LAN
	// client, another on-link host or a local appliance must not enter the
	// tunnel. Only on-link routes are used; the default route and every marked
	// or DNS destination keep the policy below.
	for _, dst := range lanDsts {
		r := netlink.NewRule()
		r.Priority = PriorityLAN
		r.Table = mainTable
		r.Protocol = RuleProtocol
		r.Dst = dst
		if dst.IP.To4() != nil {
			r.Family = unix.AF_INET
		} else if ipv6 {
			r.Family = unix.AF_INET6
		} else {
			continue
		}
		rules = append(rules, r)
	}

	// Link-local and multicast stay on the main table: DHCP, NDP, mDNS and SSDP
	// never leave the local segment, and routing them into the tunnel breaks
	// address renewal.
	for _, dst := range []string{"169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"} {
		if err := add(unix.AF_INET, PriorityLinkLocal, mainTable, 0, dst); err != nil {
			return nil, err
		}
	}
	if ipv6 {
		for _, dst := range []string{"fe80::/10", "ff00::/8"} {
			if err := add(unix.AF_INET6, PriorityLinkLocal, mainTable, 0, dst); err != nil {
				return nil, err
			}
		}
	}

	if mode == "include" {
		if err := add(unix.AF_INET, PriorityMark, TableID, mark, ""); err != nil {
			return nil, err
		}
		if ipv6 {
			if err := add(unix.AF_INET6, PriorityMark, TableID, mark, ""); err != nil {
				return nil, err
			}
		}
		return rules, nil
	}

	if err := add(unix.AF_INET, PriorityMark, mainTable, mark, ""); err != nil {
		return nil, err
	}
	if ipv6 {
		if err := add(unix.AF_INET6, PriorityMark, mainTable, mark, ""); err != nil {
			return nil, err
		}
	}
	if err := add(unix.AF_INET, PriorityTunnel, TableID, 0, ""); err != nil {
		return nil, err
	}
	if ipv6 {
		if err := add(unix.AF_INET6, PriorityTunnel, TableID, 0, ""); err != nil {
			return nil, err
		}
	}

	// Fail closed: if the tunnel table has no route (the TUN is gone), reject
	// the packet instead of leaking it through the main table.
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		if family == unix.AF_INET6 && !ipv6 {
			continue
		}
		r := netlink.NewRule()
		r.Family = family
		r.Priority = PriorityBlock
		r.Type = unix.RTN_UNREACHABLE
		r.Protocol = RuleProtocol
		rules = append(rules, r)
	}
	return rules, nil
}
