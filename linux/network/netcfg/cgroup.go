package netcfg

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// CgroupRoot is where cgroup v2 is mounted.
const CgroupRoot = "/sys/fs/cgroup"

// UserCgroupRoot is the systemd user slice for uid, or "" when it is absent.
func UserCgroupRoot(uid int) string {
	root := filepath.Join(CgroupRoot, "user.slice", "user-"+strconv.Itoa(uid)+".slice")
	if fi, err := os.Stat(root); err == nil && fi.IsDir() {
		return root
	}
	return ""
}

// CreateSessionScope creates a cgroup that holds only the session. The
// supervisor moves the session into it and marks exactly this path, so a
// session that moves itself to a parent cgroup cannot bypass the tunnel.
func CreateSessionScope(uid int) (string, error) {
	root, err := userScopeBase(CgroupRoot, uid)
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s%d-%d.scope", SessionPrefix, os.Getpid(), time.Now().UnixNano())
	if err := os.Mkdir(filepath.Join(root, name), 0o755); err != nil {
		return "", fmt.Errorf("create session cgroup: %w", err)
	}
	rel, err := filepath.Rel(CgroupRoot, filepath.Join(root, name))
	if err != nil {
		return "", err
	}
	return "/" + filepath.ToSlash(rel), nil
}

// userScopeBase finds a writable cgroup parent inside the user's delegated
// subtree. It never falls back to a parent of the user slice.
func userScopeBase(root string, uid int) (string, error) {
	userSlice := filepath.Join(root, "user.slice", "user-"+strconv.Itoa(uid)+".slice")
	service := filepath.Join(userSlice, "user@"+strconv.Itoa(uid)+".service")
	for _, dir := range []string{filepath.Join(service, "app.slice"), service, userSlice} {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			return dir, nil
		}
	}
	return "", fmt.Errorf("no cgroup v2 subtree for uid %d under %s", uid, root)
}

// MoveProcessToScope moves pid into scope and verifies the result.
func MoveProcessToScope(scope string, pid int) error {
	path := filepath.Join(CgroupRoot, scope, "cgroup.procs")
	if err := os.WriteFile(path, []byte(strconv.Itoa(pid)), 0); err != nil {
		return fmt.Errorf("move pid %d to %s: %w", pid, scope, err)
	}
	actual, err := ProcessCgroup(pid)
	if err != nil {
		return err
	}
	if actual != scope {
		return fmt.Errorf("pid %d is in %s, not %s", pid, actual, scope)
	}
	return nil
}

// ProcessCgroup returns the unified cgroup v2 path of pid.
func ProcessCgroup(pid int) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimPrefix(line, "0::"), nil
		}
	}
	return "", fmt.Errorf("cgroup v2 is required for per-app routing and session bypass")
}

// RemoveSessionScope removes an empty session cgroup. A non-empty scope is
// left alone: it still contains a process the next cleanup cannot safely kill.
func RemoveSessionScope(scope string) error {
	path := filepath.Join(CgroupRoot, scope)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove session cgroup %s: %w", scope, err)
	}
	return nil
}

// CleanupSessionScopes removes empty bpb-session scopes left by a killed
// helper. Non-empty scopes are kept: they still hold a process that the next
// start must not kill blindly.
func CleanupSessionScopes() error {
	var errs []error
	root := filepath.Join(CgroupRoot, "user.slice")
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		if strings.Count(rel, string(filepath.Separator)) > 6 {
			return filepath.SkipDir
		}
		if !strings.HasPrefix(d.Name(), SessionPrefix) || !strings.HasSuffix(d.Name(), ".scope") {
			return nil
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTEMPTY) && !errors.Is(err, syscall.EBUSY) {
			errs = append(errs, fmt.Errorf("remove stale session cgroup %s: %w", path, err))
		}
		return filepath.SkipDir
	})
	return errors.Join(errs...)
}

// ResolveApps maps desktop IDs (or cgroup paths) to the running cgroups of that
// app. A Linux "app" is a systemd app scope under the user's slice, named after
// the desktop ID (GNOME, KDE and Flatpak do this) or after its command.
//
// The supervisor currently rejects per-app modes: nftables output marks are
// applied after the route lookup, so they cannot implement split tunneling
// correctly. This resolver stays for the UI and for a future eBPF-based path.
//
// Missing apps are not an error: they may not be running yet, and the
// supervisor rescans while the tunnel is up.
func ResolveApps(uid int, apps []string) (paths, unresolved []string) {
	return resolveAppsIn(CgroupRoot, uid, apps)
}

func resolveAppsIn(root string, uid int, apps []string) (paths, unresolved []string) {
	userRoot := filepath.Join(root, "user.slice", "user-"+strconv.Itoa(uid)+".slice")
	if _, err := os.Stat(userRoot); err != nil {
		return nil, append([]string(nil), apps...)
	}
	var dirs []string
	_ = filepath.WalkDir(userRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		if strings.Count(rel, string(filepath.Separator)) > 7 {
			return filepath.SkipDir
		}
		dirs = append(dirs, "/"+filepath.ToSlash(rel))
		return nil
	})

	seen := map[string]bool{}
	for _, app := range apps {
		if strings.HasPrefix(app, "/") {
			if fi, err := os.Stat(filepath.Join(root, app)); err == nil && fi.IsDir() {
				if !seen[app] {
					seen[app] = true
					paths = append(paths, app)
				}
			} else {
				unresolved = append(unresolved, app)
			}
			continue
		}
		found := false
		for _, dir := range dirs {
			if matchesDesktopApp(filepath.Base(dir), app) {
				if !seen[dir] {
					seen[dir] = true
					paths = append(paths, dir)
				}
				found = true
			}
		}
		if !found {
			unresolved = append(unresolved, app)
		}
	}
	return paths, unresolved
}

var (
	scopeSuffix = regexp.MustCompile(`-\d+\.(scope|service)$`)
	unitSuffix  = regexp.MustCompile(`\.(scope|service)$`)
	trailPID    = regexp.MustCompile(`-\d+$`)
)

// matchesDesktopApp compares a scope name with a desktop ID. Examples:
//
//	app-org.mozilla.firefox-1769290.scope            org.mozilla.firefox.desktop
//	app-gnome-firefox\x2dvpn\x2dclient-4579.scope    firefox-vpn-client.desktop
//	app-flatpak-org.telegram.desktop-2800443922.scope org.telegram.desktop.desktop
func matchesDesktopApp(scope, id string) bool {
	name := scopeSuffix.ReplaceAllString(scope, "")
	name = trailPID.ReplaceAllString(unitSuffix.ReplaceAllString(name, ""), "")
	name = strings.ReplaceAll(name, `\x2d`, "-")
	name = strings.ToLower(name)
	want := strings.ToLower(strings.TrimSuffix(id, ".desktop"))
	if name == want {
		return true
	}
	for _, prefix := range []string{"app-gnome-", "app-flatpak-", "app-"} {
		if strings.HasPrefix(name, prefix) {
			if name[len(prefix):] == want {
				return true
			}
		}
	}
	return false
}
