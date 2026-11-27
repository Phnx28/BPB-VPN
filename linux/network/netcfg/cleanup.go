package netcfg

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// CleanupStale removes rules, the nftables table and a stale BPB TUN left by a
// helper that was killed before it could roll back. It must only run while
// holding the helper lock, and it only removes objects with BPB's exact
// signature.
func CleanupStale() error {
	var errs []error
	if exists, err := tableExists(); err != nil {
		errs = append(errs, err)
	} else if exists {
		if err := deleteNFT(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			errs = append(errs, fmt.Errorf("list rules: %w", err))
			continue
		}
		for i := range rules {
			r := rules[i]
			if !isOurRule(&r) {
				continue
			}
			if r.Priority == PriorityBlock {
				// RuleList does not carry the action type.
				r.Type = unix.RTN_UNREACHABLE
			}
			if err := netlink.RuleDel(&r); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, fmt.Errorf("delete stale rule %d: %w", r.Priority, err))
			}
		}
	}
	if err := deleteStaleTun(); err != nil {
		errs = append(errs, err)
	}
	if err := CleanupSessionScopes(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// deleteStaleTun removes a tunnel only when it carries the exact BPB address.
// A link with the same name but another owner is left in place.
func deleteStaleTun() error {
	links, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("list links: %w", err)
	}
	for _, link := range links {
		name := link.Attrs().Name
		if !strings.HasPrefix(name, "xray") && !strings.HasPrefix(name, "bpb") {
			continue
		}
		if link.Attrs().Alias != LinkAlias {
			continue
		}
		ours, err := hasBPBAddress(link)
		if err != nil {
			return err
		}
		if !ours {
			continue
		}
		if err := netlink.LinkDel(link); err != nil && !errors.Is(err, unix.ENODEV) {
			return fmt.Errorf("delete stale %s: %w", name, err)
		}
	}
	return nil
}

func hasBPBAddress(link netlink.Link) (bool, error) {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		addrs, err := netlink.AddrList(link, family)
		if err != nil {
			return false, fmt.Errorf("addresses of %s: %w", link.Attrs().Name, err)
		}
		for _, addr := range addrs {
			if addr.IPNet != nil && (addr.IPNet.String() == TunIPv4 || addr.IPNet.String() == TunIPv6) {
				return true, nil
			}
		}
	}
	return false, nil
}

func isOurRule(r *netlink.Rule) bool {
	if r.Protocol != RuleProtocol {
		return false
	}
	switch r.Priority {
	case PriorityLAN:
		if r.Table != unix.RT_TABLE_MAIN || r.Dst == nil {
			return false
		}
		ones, bits := r.Dst.Mask.Size()
		return ones > 0 && ones < bits
	case PrioritySession:
		return r.Table == unix.RT_TABLE_MAIN && r.UIDRange != nil
	case PriorityLinkLocal:
		if r.Table != unix.RT_TABLE_MAIN || r.Dst == nil {
			return false
		}
		switch r.Dst.String() {
		case "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fe80::/10", "ff00::/8":
			return true
		}
		return false
	case PriorityMark:
		return (r.Mark == MarkBypass && r.Table == unix.RT_TABLE_MAIN) ||
			(r.Mark == MarkOnly && r.Table == TableID)
	case PriorityTunnel:
		return r.Table == TableID
	case PriorityBlock:
		// RuleList does not copy the action type, but the table is unset.
		return r.Table == unix.RT_TABLE_UNSPEC
	}
	return false
}

// ValidateAppCgroup checks that path is a real systemd app scope inside the
// user's slice. It rejects the user slice, the user service, and every other
// ancestor of the session: marking one of those would bypass the tunnel for
// processes the user did not select.
func ValidateAppCgroup(uid int, path, session string) error {
	if !cgPath.MatchString(path) {
		return fmt.Errorf("invalid cgroup %q", path)
	}
	fi, err := os.Stat(CgroupRoot + path)
	if err != nil || !fi.IsDir() {
		return fmt.Errorf("app cgroup %s does not exist", path)
	}
	base := filepath.Base(path)
	if !strings.HasSuffix(base, ".scope") {
		return fmt.Errorf("app cgroup %s is not a systemd scope", path)
	}
	if path == session || strings.HasPrefix(session, path+"/") {
		return fmt.Errorf("app cgroup %s contains the BPB session", path)
	}
	if strings.HasPrefix(path, session+"/") {
		return fmt.Errorf("app cgroup %s is inside the BPB session", path)
	}
	prefix := fmt.Sprintf("/user.slice/user-%d.slice/", uid)
	if !strings.HasPrefix(path, prefix) {
		return fmt.Errorf("app cgroup %s is outside user-%d's slice", path, uid)
	}
	// Require service/slice/scope. The login session, the user service and a
	// bare slice are too broad to mark.
	rel := strings.TrimPrefix(path, prefix)
	parts := strings.Split(rel, "/")
	if len(parts) < 3 {
		return fmt.Errorf("app cgroup %s is too broad; select an application scope", path)
	}
	return nil
}
