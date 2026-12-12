package targets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadTheRepositoryCatalogue(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..", "lab", "targets")
	if _, err := os.Stat(root); err != nil {
		t.Skip("catalogue not present")
	}
	got, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 || got[0].ID != "vt-01-stack" || got[4].ID != "vt-05-proto" || !got[4].HasFuzzer {
		t.Fatalf("%+v", got)
	}
	if len(got[0].VulnSHA256) != 64 || got[0].VulnSHA256 == got[0].FixedSHA256 {
		t.Fatalf("digests %+v", got[0])
	}
	again, _ := Load(root)
	if again[2].FixedSHA256 != got[2].FixedSHA256 {
		t.Fatal("digests must be stable")
	}
}

func TestLoadMissingRoot(t *testing.T) {
	got, err := Load(filepath.Join(t.TempDir(), "none"))
	if err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
}

func TestLoadRejectsMismatchedID(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "vt-01-stack")
	_ = os.MkdirAll(filepath.Join(dir, "vuln"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "target.json"), []byte(`{"id":"vt-99-other"}`), 0o644)
	if _, err := Load(root); err == nil {
		t.Fatal("a mismatched id must be rejected")
	}
}
