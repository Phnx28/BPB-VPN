package netcfg

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const (
	nftTable = "bpb_net"
	nftMark  = "bpb-net" // ownership marker on every rule and the marker chain
)

// nftBinary finds nft in the fixed system locations. It never trusts a login
// PATH: pkexec starts the helper with a minimal environment.
func nftBinary() (string, error) {
	for _, p := range []string{"/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft", "/bin/nft"} {
		if isExecutable(p) {
			return p, nil
		}
	}
	return "", errors.New("nftables is required: install the nft package")
}

func isExecutable(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return false
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return false
	}
	return exec.Command(path, "--version").Run() == nil
}

func tableExists() (bool, error) {
	nft, err := nftBinary()
	if err != nil {
		return false, err
	}
	out, err := exec.Command(nft, "list", "table", "inet", nftTable).CombinedOutput()
	if err == nil {
		return true, nil
	}
	// Exit status 1 with "No such file or directory" is the normal absence.
	if strings.Contains(string(out), "No such file or directory") {
		return false, nil
	}
	return false, fmt.Errorf("nft list: %s: %w", strings.TrimSpace(string(out)), err)
}

// tableIsOurs reports whether the existing table carries both the marker chain
// and the BPB comment. A table without them belongs to something else and is
// left alone.
func tableIsOurs() (bool, error) {
	exists, err := tableExists()
	if err != nil || !exists {
		return false, err
	}
	nft, err := nftBinary()
	if err != nil {
		return false, err
	}
	out, err := exec.Command(nft, "list", "table", "inet", nftTable).CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("nft list: %s: %w", strings.TrimSpace(string(out)), err)
	}
	text := string(out)
	return strings.Contains(text, "chain marker") && strings.Contains(text, nftMark), nil
}

// nftQuote escapes a cgroup path for nft's double-quoted string syntax.
func nftQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

// applyNFT replaces the whole BPB table in one nftables batch, so the old marks
// stay in force until the new ones commit.
func applyNFT(paths []string, mark uint32) error {
	nft, err := nftBinary()
	if err != nil {
		return err
	}
	exists, err := tableExists()
	if err != nil {
		return err
	}
	var b strings.Builder
	if exists {
		if ours, err := tableIsOurs(); err != nil {
			return err
		} else if !ours {
			return fmt.Errorf("nft table inet %s exists and was not created by BPB", nftTable)
		}
		b.WriteString("flush table inet " + nftTable + "\n")
	}
	b.WriteString("table inet " + nftTable + " {\n")
	b.WriteString("  chain marker {\n    counter comment \"" + nftMark + "\"\n  }\n")
	b.WriteString("  chain output {\n    type filter hook output priority 0; policy accept;\n")
	for _, cg := range paths {
		level := strings.Count(strings.TrimPrefix(cg, "/"), "/") + 1
		fmt.Fprintf(&b,
			"    socket cgroupv2 level %d \"%s\" counter meta mark set 0x%x comment \"%s\"\n",
			level, nftQuote(strings.TrimPrefix(cg, "/")), mark, nftMark)
	}
	b.WriteString("  }\n}\n")

	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func deleteNFT() error {
	exists, err := tableExists()
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	ours, err := tableIsOurs()
	if err != nil {
		return err
	}
	if !ours {
		return fmt.Errorf("nft table inet %s exists and was not created by BPB", nftTable)
	}
	nft, err := nftBinary()
	if err != nil {
		return err
	}
	if out, err := exec.Command(nft, "delete", "table", "inet", nftTable).CombinedOutput(); err != nil {
		return fmt.Errorf("nft delete: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}
