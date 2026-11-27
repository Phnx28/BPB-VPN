//go:build linux

package netcfg

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestSetupRollback needs CAP_NET_ADMIN. Run it in a disposable namespace:
//
//	unshare -Urn env BPB_NET_TEST=1 go test ./netcfg -run TestSetupRollback
func TestSetupRollback(t *testing.T) {
	if os.Getenv("BPB_NET_TEST") != "1" {
		t.Skip("netcfg integration test: run in a disposable user+net namespace")
	}
	requireDisposableNetns(t)
	if _, err := nftBinary(); err != nil {
		t.Skip(err)
	}
	if err := CleanupStale(); err != nil {
		t.Fatal(err)
	}
	cg, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	cgroup := ""
	for _, line := range strings.Split(strings.TrimSpace(string(cg)), "\n") {
		if strings.HasPrefix(line, "0::") {
			cgroup = strings.TrimPrefix(line, "0::")
		}
	}
	if cgroup == "" {
		t.Skip("cgroup v2 is not available")
	}
	cgroup = makeTestScope(t)

	// A stand-in uplink in the main table: a bypass lookup must resolve there,
	// exactly as it does on a real host.
	for _, args := range [][]string{
		{"link", "add", "phys0", "type", "dummy"},
		{"link", "set", "phys0", "up"},
		{"addr", "add", "192.0.2.2/24", "dev", "phys0"},
		{"route", "add", "default", "dev", "phys0"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s: %v", args, out, err)
		}
	}
	defer exec.Command("ip", "link", "del", "phys0").Run()

	tun, err := Setup(Request{Dev: "xray0", MTU: 1400, Session: cgroup, PID: os.Getpid()})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if !tun.IPV6() {
		t.Log("IPv6 is disabled on this host")
	}

	link, err := netlink.LinkByName("xray0")
	if err != nil {
		t.Fatalf("tunnel link: %v", err)
	}
	if link.Attrs().MTU != 1400 {
		t.Fatalf("MTU = %d", link.Attrs().MTU)
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil || len(addrs) == 0 || addrs[0].IP.String() != "10.10.14.1" {
		t.Fatalf("addresses = %v, %v", addrs, err)
	}

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: TableID}, netlink.RT_FILTER_TABLE)
	if err != nil || len(routes) != 1 {
		t.Fatalf("routes = %v, %v", routes, err)
	}
	if exists, err := tableExists(); err != nil || !exists {
		t.Fatalf("nft table exists=%v err=%v", exists, err)
	}
	assertRule(t, unix.AF_INET, PriorityMark, MarkBypass, true)
	assertRule(t, unix.AF_INET, PriorityTunnel, 0, true)
	assertRule(t, unix.AF_INET, PriorityLAN, 0, true)
	rules, err := netlink.RuleList(unix.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	blocked := false
	for _, r := range rules {
		if r.Priority == PriorityBlock {
			blocked = true
		}
	}
	if !blocked {
		t.Fatalf("the fail-closed rule is missing: %+v", rules)
	}
	if out, _ := exec.Command("ip", "rule", "show").CombinedOutput(); !strings.Contains(string(out), "12003:") ||
		!strings.Contains(string(out), "unreachable") {
		t.Fatalf("fail-closed rule is not unreachable: %s", out)
	}

	out, err := exec.Command("ip", "route", "get", "203.0.113.1").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "dev xray0") {
		t.Fatalf("unmarked route = %q, %v", out, err)
	}
	out, _ = exec.Command("ip", "route", "get", "203.0.113.1", "mark", "0x6270").CombinedOutput()
	if strings.Contains(string(out), "dev xray0") || !strings.Contains(string(out), "dev phys0") {
		t.Fatalf("marked route did not use the physical link: %q", out)
	}
	out, _ = exec.Command("ip", "route", "get", "169.254.1.1").CombinedOutput()
	if strings.Contains(string(out), "dev xray0") {
		t.Fatalf("link-local route went into the tunnel: %q", out)
	}
	// On-link replies stay on the physical link, while the tunnel DNS address
	// and every default-route destination keep the tunnel policy.
	out, _ = exec.Command("ip", "route", "get", "192.0.2.3").CombinedOutput()
	if !strings.Contains(string(out), "dev phys0") {
		t.Fatalf("an on-link LAN destination did not use the physical link: %q", out)
	}
	out, _ = exec.Command("ip", "route", "get", TunDNS).CombinedOutput()
	if !strings.Contains(string(out), "dev xray0") {
		t.Fatalf("the tunnel DNS address left the tunnel: %q", out)
	}
	out, _ = exec.Command("ip", "route", "get", "203.0.113.9").CombinedOutput()
	if !strings.Contains(string(out), "dev xray0") {
		t.Fatalf("a non-on-link destination bypassed the tunnel: %q", out)
	}
	table, err := exec.Command("nft", "list", "table", "inet", "bpb_net").CombinedOutput()
	if err != nil || !strings.Contains(string(table), strings.TrimPrefix(cgroup, "/")) {
		t.Fatalf("nft marks = %q, %v", table, err)
	}

	if err := tun.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := netlink.LinkByName("xray0"); err == nil {
		t.Fatal("tunnel link survived rollback")
	}
	if exists, err := tableExists(); err != nil || exists {
		t.Fatalf("nft table after rollback: %v, %v", exists, err)
	}
	assertRule(t, unix.AF_INET, PriorityMark, MarkBypass, false)
	assertRule(t, unix.AF_INET, PriorityTunnel, 0, false)
	assertRule(t, unix.AF_INET, PriorityLAN, 0, false)
}

func requireDisposableNetns(t *testing.T) {
	t.Helper()
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Skipf("cannot read the uid map: %v", err)
	}
	fields := strings.Fields(string(uidMap))
	if len(fields) < 3 || (fields[1] == "0" && fields[2] == "4294967295") {
		t.Skip("refusing to change routes in the host user namespace")
	}
	if out, _ := exec.Command("ip", "route", "show", "default").CombinedOutput(); strings.TrimSpace(string(out)) != "" {
		t.Skip("refusing to change a network namespace that already has a default route")
	}
	if out, _ := exec.Command("ip", "-6", "route", "show", "default").CombinedOutput(); strings.TrimSpace(string(out)) != "" {
		t.Skip("refusing to change a network namespace that already has an IPv6 default route")
	}
	if out, err := exec.Command("ip", "link", "add", "bpb-probe", "type", "dummy").CombinedOutput(); err != nil {
		t.Skipf("no CAP_NET_ADMIN in this namespace: %s: %v", out, err)
	}
	_ = exec.Command("ip", "link", "del", "bpb-probe").Run()
}

func assertRule(t *testing.T, family, priority int, mark uint32, want bool) {
	t.Helper()
	rules, err := netlink.RuleList(family)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Priority == priority && (mark == 0 || r.Mark == mark) {
			if want {
				return
			}
			t.Fatalf("rule %d survived", priority)
		}
	}
	if want {
		t.Fatalf("rule %d is missing", priority)
	}
}

func makeTestScope(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`user-(\d+)\.slice`)
	m := re.FindStringSubmatch(string(b))
	if len(m) != 2 {
		t.Skip("the test process is not in a systemd user slice")
	}
	base := filepath.Join(CgroupRoot, "user.slice", "user-"+m[1]+".slice", "user@"+m[1]+".service", "app.slice")
	if fi, err := os.Stat(base); err != nil || !fi.IsDir() {
		t.Skipf("no writable user app slice: %v", err)
	}
	dir := filepath.Join(base, fmt.Sprintf("%s%d-%d.scope", SessionPrefix, os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Skipf("create test cgroup: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	rel, err := filepath.Rel(CgroupRoot, dir)
	if err != nil {
		t.Fatal(err)
	}
	return "/" + filepath.ToSlash(rel)
}

func TestCleanupStale(t *testing.T) {
	if os.Getenv("BPB_NET_TEST") != "1" {
		t.Skip("netcfg integration test: run in a disposable user+net namespace")
	}
	requireDisposableNetns(t)
	if _, err := nftBinary(); err != nil {
		t.Skip(err)
	}
	if err := CleanupStale(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ip", "link", "show", "xray0").CombinedOutput(); err == nil {
		t.Fatalf("xray0 already exists: %s", out)
	}
	if exists, err := tableExists(); err != nil || exists {
		t.Fatalf("stale table left: %v %v", exists, err)
	}
	if err := CleanupStale(); err != nil && !errors.Is(err, unix.ENOENT) {
		t.Fatal(err)
	}
}

func TestCleanupLeavesForeignObjects(t *testing.T) {
	if os.Getenv("BPB_NET_TEST") != "1" {
		t.Skip("netcfg integration test: run in a disposable user+net namespace")
	}
	requireDisposableNetns(t)
	nft, err := nftBinary()
	if err != nil {
		t.Skip(err)
	}
	if err := CleanupStale(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(nft, "add", "table", "inet", nftTable).CombinedOutput(); err != nil {
		t.Fatalf("create foreign table: %s: %v", out, err)
	}
	defer exec.Command(nft, "delete", "table", "inet", nftTable).Run()

	foreign := netlink.NewRule()
	foreign.Family = unix.AF_INET
	foreign.Priority = PriorityTunnel
	foreign.Table = unix.RT_TABLE_MAIN
	foreign.Protocol = unix.RTPROT_STATIC
	if err := netlink.RuleAdd(foreign); err != nil {
		t.Fatalf("add foreign rule: %v", err)
	}
	defer netlink.RuleDel(foreign)

	if err := CleanupStale(); err == nil {
		t.Fatal("a foreign table without the BPB marker was accepted")
	}
	if exists, err := tableExists(); err != nil || !exists {
		t.Fatalf("the foreign table was deleted: %v %v", exists, err)
	}
	rules, err := netlink.RuleList(unix.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rules {
		if r.Priority == PriorityTunnel && r.Table == unix.RT_TABLE_MAIN && r.Protocol == unix.RTPROT_STATIC {
			found = true
		}
	}
	if !found {
		t.Fatal("the foreign rule was deleted")
	}
}

func TestCleanupRemovesOwnObjects(t *testing.T) {
	if os.Getenv("BPB_NET_TEST") != "1" {
		t.Skip("netcfg integration test: run in a disposable user+net namespace")
	}
	requireDisposableNetns(t)
	if _, err := nftBinary(); err != nil {
		t.Skip(err)
	}
	if err := CleanupStale(); err != nil {
		t.Fatal(err)
	}
	scope := makeTestScope(t)
	tun, err := Setup(Request{Dev: "xray0", MTU: 1400, Session: scope, SessionUID: os.Getuid(), PID: os.Getpid()})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if err := CleanupStale(); err != nil {
		t.Fatal(err)
	}
	if _, err := netlink.LinkByName("xray0"); err == nil {
		t.Fatal("xray0 survived cleanup")
	}
	if exists, err := tableExists(); err != nil || exists {
		t.Fatalf("the table survived cleanup: %v %v", exists, err)
	}
	assertRule(t, unix.AF_INET, PriorityMark, MarkBypass, false)
	assertRule(t, unix.AF_INET, PriorityTunnel, 0, false)
	assertRule(t, unix.AF_INET, PriorityLAN, 0, false)
	if out, _ := exec.Command("ip", "rule", "show").CombinedOutput(); strings.Contains(string(out), "uidrange "+strconv.Itoa(os.Getuid())+"-"+strconv.Itoa(os.Getuid())) {
		t.Fatal("the uid rule survived cleanup")
	}
}

// TestUIDRule proves the session bypass is a pre-route uid selector, not an
// output mark (an output mark is applied after the route lookup).
func TestUIDRule(t *testing.T) {
	if os.Getenv("BPB_NET_TEST") != "1" {
		t.Skip("netcfg integration test: run in a disposable user+net namespace")
	}
	requireDisposableNetns(t)
	if _, err := nftBinary(); err != nil {
		t.Skip(err)
	}
	if err := CleanupStale(); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"link", "add", "phys0", "type", "dummy"},
		{"link", "set", "phys0", "up"},
		{"route", "add", "default", "dev", "phys0"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s: %v", args, out, err)
		}
	}
	defer exec.Command("ip", "link", "del", "phys0").Run()
	scope := makeTestScope(t)

	tun, err := Setup(Request{Dev: "xray0", MTU: 1400, Session: scope, SessionUID: os.Getuid(), PID: os.Getpid()})
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := exec.Command("ip", "rule", "show").CombinedOutput(); !strings.Contains(string(out), "uidrange "+strconv.Itoa(os.Getuid())+"-"+strconv.Itoa(os.Getuid())) {
		t.Fatalf("the uid rule is missing: %s", out)
	}
	if out, _ := exec.Command("ip", "route", "get", "203.0.113.1").CombinedOutput(); !strings.Contains(string(out), "dev phys0") {
		t.Fatalf("the session uid did not bypass the tunnel: %s", out)
	}
	if err := tun.Close(); err != nil {
		t.Fatal(err)
	}

	tun, err = Setup(Request{Dev: "xray0", MTU: 1400, Session: scope, PID: os.Getpid()})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if out, _ := exec.Command("ip", "route", "get", "203.0.113.1").CombinedOutput(); !strings.Contains(string(out), "dev xray0") {
		t.Fatalf("uid 0 must not add a bypass rule: %s", out)
	}
}
