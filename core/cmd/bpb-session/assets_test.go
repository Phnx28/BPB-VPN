package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyAssetsCopiesMissingFiles(t *testing.T) {
	assets := t.TempDir()
	data := t.TempDir()
	for _, name := range geoFiles {
		if err := os.WriteFile(filepath.Join(assets, name), []byte("geo "+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyAssets(assets, data); err != nil {
		t.Fatal(err)
	}
	for _, name := range geoFiles {
		b, err := os.ReadFile(filepath.Join(data, name))
		if err != nil || string(b) != "geo "+name {
			t.Fatalf("%s: %q %v", name, b, err)
		}
	}
	// A second call must not overwrite user-updated files, even when their size differs.
	updated := []byte("updated geoip.dat with a different size")
	if err := os.WriteFile(filepath.Join(data, "geoip.dat"), updated, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyAssets(assets, data); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(data, "geoip.dat")); string(b) != string(updated) {
		t.Fatalf("bundle overwrote an updated file: %q", b)
	}
	// An empty destination file is repaired from the bundle.
	if err := os.WriteFile(filepath.Join(data, "geosite.dat"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyAssets(assets, data); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(data, "geosite.dat")); string(b) != "geo geosite.dat" {
		t.Fatalf("empty file was not repaired: %q", b)
	}
}

func TestCopyAssetsReportsMissingFile(t *testing.T) {
	assets := t.TempDir()
	if err := copyAssets(assets, t.TempDir()); err == nil {
		t.Fatal("missing geo file was accepted")
	}
}

func TestSaveGeoAssetsChecksEveryFileFirst(t *testing.T) {
	data := t.TempDir()
	good := []byte("good")
	sum := sha256.Sum256(good)
	hash := hex.EncodeToString(sum[:])
	bad := sha256.Sum256([]byte("other"))
	err := saveGeoAssets(data, map[string]assetFile{
		"geoip.dat":   {Data: good, SHA256: hash},
		"geosite.dat": {Data: good, SHA256: hex.EncodeToString(bad[:])},
	})
	if err == nil {
		t.Fatal("a bad checksum was accepted")
	}
	if _, err := os.Stat(filepath.Join(data, "geoip.dat")); !os.IsNotExist(err) {
		t.Fatal("a file was written despite the failed checksum")
	}
	if err := saveGeoAssets(data, map[string]assetFile{
		"geoip.dat": {Data: good, SHA256: hash},
	}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(data, "geoip.dat")); string(b) != "good" {
		t.Fatalf("saved file = %q", b)
	}
}

func TestSaveGeoAssetsRejectsUnknownName(t *testing.T) {
	if err := saveGeoAssets(t.TempDir(), map[string]assetFile{"passwd": {}}); err == nil {
		t.Fatal("unknown name accepted")
	}
}
