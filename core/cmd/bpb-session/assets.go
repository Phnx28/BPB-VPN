package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// geoFiles are copied out of the read-only bundle so Xray, Tor and the
// geo-asset updater can read and replace them.
var geoFiles = []string{"geoip.dat", "geosite.dat", "tor_geoip", "tor_geoip6"}

func assetsDir(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil || !fi.IsDir() {
		return "", fmt.Errorf("assets directory %s is not readable", path)
	}
	return filepath.Clean(path), nil
}

// dataDir follows the XDG base directory spec. BPB_DATA_DIR overrides it for
// tests and for packaging.
func dataDir() (string, error) {
	if v := os.Getenv("BPB_DATA_DIR"); v != "" {
		return filepath.Clean(v), nil
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		return filepath.Join(v, "bpb"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find the data directory: %w", err)
	}
	return filepath.Join(home, ".local", "share", "bpb"), nil
}

// copyAssets seeds missing or empty asset files from the read-only bundle into
// the data directory without overwriting user-updated geo assets.
func copyAssets(assets, data string) error {
	for _, name := range geoFiles {
		src := filepath.Join(assets, name)
		dst := filepath.Join(data, name)
		if _, err := os.Stat(src); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s is missing from %s", name, assets)
			}
			return err
		}
		dfi, err := os.Stat(dst)
		if err == nil && dfi.Mode().IsRegular() && dfi.Size() > 0 {
			continue
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := copyFile(src, dst); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	if _, err := out.ReadFrom(in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// saveGeoAssets validates every file's SHA-256 before replacing any of them.
func saveGeoAssets(data string, files map[string]assetFile) error {
	if len(files) == 0 {
		return errors.New("no geo files were given")
	}
	for name, file := range files {
		if name != "geoip.dat" && name != "geosite.dat" {
			return fmt.Errorf("unknown geo file %q", name)
		}
		sum := sha256.Sum256(file.Data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), file.SHA256) {
			return fmt.Errorf("%s doesn't match its checksum", name)
		}
	}
	for name, file := range files {
		out, err := os.CreateTemp(data, name+".tmp-*")
		if err != nil {
			return err
		}
		tmp := out.Name()
		if _, err := out.Write(file.Data); err != nil {
			out.Close()
			os.Remove(tmp)
			return err
		}
		if err := out.Close(); err != nil {
			os.Remove(tmp)
			return err
		}
		if err := os.Rename(tmp, filepath.Join(data, name)); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	return nil
}

type assetFile struct {
	Data   []byte
	SHA256 string
}

func readJSONFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("%s is not valid JSON", filepath.Base(path))
	}
	return b, nil
}
