// Package targets reads the catalogue of educational targets
// (lab/targets/<id>/target.json) and fingerprints each target's sources,
// so a finding can name exactly which code it concerns.
package targets

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// Target is one catalogue entry.
type Target struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	CWE          []string `json:"cwe"`
	VulnSHA256   string   `json:"vuln_sha256"`
	FixedSHA256  string   `json:"fixed_sha256"`
	SourcePath   string   `json:"source_path"`
	HasFuzzer    bool     `json:"has_fuzzer"`
	ExploitCheck []string `json:"exploit_check"`
}

var idPattern = regexp.MustCompile(`^vt-[0-9]{2}-[a-z0-9-]{2,30}$`)

func digest(dir string) (string, error) {
	h := sha256.New()
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(files)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return "", err
		}
		rel, _ := filepath.Rel(dir, f)
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00", filepath.ToSlash(rel), len(raw))
		h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Load reads every target under root. A missing root yields an empty
// catalogue (pf-labd runs without targets mounted).
func Load(root string) ([]Target, error) {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return []Target{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Target{}
	for _, e := range entries {
		dir := filepath.Join(root, e.Name())
		raw, err := os.ReadFile(filepath.Join(dir, "target.json"))
		if err != nil {
			continue
		}
		var t Target
		if err := json.Unmarshal(raw, &t); err != nil || t.ID != e.Name() || !idPattern.MatchString(t.ID) {
			return nil, fmt.Errorf("target %s: invalid target.json", e.Name())
		}
		if t.VulnSHA256, err = digest(filepath.Join(dir, "vuln")); err != nil {
			return nil, fmt.Errorf("target %s: %w", t.ID, err)
		}
		if t.FixedSHA256, err = digest(filepath.Join(dir, "fixed")); err != nil {
			return nil, fmt.Errorf("target %s: %w", t.ID, err)
		}
		t.SourcePath = "lab/targets/" + t.ID
		_, ferr := os.Stat(filepath.Join(dir, "fuzz.c"))
		t.HasFuzzer = ferr == nil
		checks, _ := os.ReadDir(filepath.Join(dir, "exploit-check"))
		for _, c := range checks {
			t.ExploitCheck = append(t.ExploitCheck, c.Name())
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
