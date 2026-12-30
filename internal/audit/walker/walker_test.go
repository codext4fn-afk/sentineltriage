package walker

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func collect(t *testing.T, opts Options) (map[string]File, *Result) {
	t.Helper()
	got := map[string]File{}
	var skipped []Skip
	res, err := Walk(context.Background(), opts, func(tg Target) error {
		f, skip := tg.Read()
		if skip != nil {
			skipped = append(skipped, *skip)
			return nil
		}
		got[f.Rel] = f
		return nil
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	res.Skipped = append(res.Skipped, skipped...)
	return got, res
}

func TestWalkSelectsTextPrunesExcludes(t *testing.T) {
	root := writeTree(t, map[string]string{
		"Dockerfile":            "FROM alpine",
		"k8s/pod.yaml":          "kind: Pod",
		"node_modules/dep/x.js": "secret",
		"vendor/lib.go":         "package lib",
		"nested/.git/config":    "[core]",
		"src/app.go":            "package main",
		"build/out.txt":         "artifact",
	})
	got, _ := collect(t, Options{Roots: []string{root}})
	want := []string{"Dockerfile", "k8s/pod.yaml", "src/app.go"}
	var have []string
	for k := range got {
		have = append(have, k)
	}
	slices.Sort(have)
	if !slices.Equal(have, want) {
		t.Errorf("selected %v, want %v", have, want)
	}
}

func TestWalkCustomExcludeGlob(t *testing.T) {
	root := writeTree(t, map[string]string{
		"app.js":     "code",
		"app.min.js": "minified",
		"keep.txt":   "x",
	})
	got, res := collect(t, Options{Roots: []string{root}, Exclude: []string{"**/*.min.js"}})
	if _, ok := got["app.min.js"]; ok {
		t.Error("*.min.js not excluded")
	}
	if _, ok := got["app.js"]; !ok {
		t.Error("app.js wrongly excluded")
	}
	_ = res
}

func TestWalkBinaryAndSizeCap(t *testing.T) {
	root := writeTree(t, map[string]string{
		"text.conf": strings.Repeat("a", 100),
		"big.conf":  strings.Repeat("b", 500),
	})
	if err := os.WriteFile(filepath.Join(root, "image.bin"), []byte{'P', 'K', 0x00, 0x01, 'x'}, 0o644); err != nil {
		t.Fatal(err)
	}
	got, res := collect(t, Options{Roots: []string{root}, MaxFileBytes: 200})
	if _, ok := got["image.bin"]; ok {
		t.Error("binary file not skipped")
	}
	big := got["big.conf"]
	if !big.Truncated || len(big.Content) != 200 {
		t.Errorf("size cap not applied: truncated=%v len=%d", big.Truncated, len(big.Content))
	}
	if got["text.conf"].Truncated {
		t.Error("small file wrongly marked truncated")
	}
	reasons := map[string]bool{}
	for _, s := range res.Skipped {
		reasons[s.Reason] = true
	}
	if !reasons["binary"] {
		t.Errorf("binary skip not recorded: %+v", res.Skipped)
	}
}

func TestWalkDoesNotFollowSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privilege on Windows")
	}
	root := writeTree(t, map[string]string{"real/secret.conf": "data"})
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "target.conf"), []byte("external"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "target.conf"), filepath.Join(root, "link.conf")); err != nil {
		t.Fatal(err)
	}
	got, res := collect(t, Options{Roots: []string{root}})
	if _, ok := got["link.conf"]; ok {
		t.Error("symlink was followed; external content leaked into audit")
	}
	if !slices.ContainsFunc(res.Skipped, func(s Skip) bool { return s.Reason == "symlink" }) {
		t.Errorf("symlink skip not recorded: %+v", res.Skipped)
	}
}

func TestWalkSelectFiltersTargets(t *testing.T) {
	root := writeTree(t, map[string]string{"Dockerfile": "FROM x", "notes.txt": "n"})
	var seen []string
	res, err := Walk(context.Background(), Options{Roots: []string{root}, Select: func(rel string) bool {
		return rel == "Dockerfile"
	}}, func(tg Target) error { seen = append(seen, tg.Rel); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != "Dockerfile" {
		t.Errorf("selected %v, want [Dockerfile]", seen)
	}
	if len(res.Skipped) != 0 {
		t.Errorf("rejected files reported as skips: %+v", res.Skipped)
	}
}

func TestWalkBinaryDetectedFromHeadOnly(t *testing.T) {
	root := t.TempDir()
	big := append([]byte{0x7f, 'E', 'L', 'F', 0x00}, make([]byte, 4<<20)...)
	if err := os.WriteFile(filepath.Join(root, "tool"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	_, res := collect(t, Options{Roots: []string{root}})
	if len(res.Skipped) != 1 || res.Skipped[0].Reason != "binary" {
		t.Errorf("skips = %+v, want one binary skip", res.Skipped)
	}
}

func TestWalkCancellation(t *testing.T) {
	root := writeTree(t, map[string]string{"a.conf": "1", "b.conf": "2", "c.conf": "3"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Walk(ctx, Options{Roots: []string{root}}, func(Target) error { return nil })
	if err == nil {
		t.Error("cancelled walk returned nil error")
	}
}

func TestWalkMissingRootRecorded(t *testing.T) {
	_, res := collect(t, Options{Roots: []string{filepath.Join(t.TempDir(), "absent")}})
	if len(res.Skipped) == 0 {
		t.Error("missing root produced no skip record")
	}
}

func rels(got map[string]File) []string {
	var out []string
	for k := range got {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func TestWalkFileAsRoot(t *testing.T) {
	root := writeTree(t, map[string]string{"Dockerfile": "FROM alpine"})
	got, _ := collect(t, Options{Roots: []string{filepath.Join(root, "Dockerfile")}})
	if want := []string{"Dockerfile"}; !slices.Equal(rels(got), want) {
		t.Errorf("selected %v, want %v", rels(got), want)
	}
}

func TestWalkFollowsSymlinkedRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privilege on Windows")
	}
	root := writeTree(t, map[string]string{"real/Dockerfile": "FROM alpine"})
	link := filepath.Join(root, "link")
	if err := os.Symlink(filepath.Join(root, "real"), link); err != nil {
		t.Fatal(err)
	}
	got, _ := collect(t, Options{Roots: []string{link}})
	if want := []string{"Dockerfile"}; !slices.Equal(rels(got), want) {
		t.Errorf("selected %v, want %v", rels(got), want)
	}
}

func TestWalkReportsPathsFromWorkingDirectory(t *testing.T) {
	root := writeTree(t, map[string]string{"infra/a/Dockerfile": "x", "infra/b/Dockerfile": "x"})
	t.Chdir(root)
	for _, tc := range []struct {
		roots, want []string
	}{
		{[]string{"."}, []string{"infra/a/Dockerfile", "infra/b/Dockerfile"}},
		{[]string{"infra/"}, []string{"infra/a/Dockerfile", "infra/b/Dockerfile"}},
		{[]string{"infra/a", "infra/b"}, []string{"infra/a/Dockerfile", "infra/b/Dockerfile"}},
		{[]string{"./infra/a/Dockerfile"}, []string{"infra/a/Dockerfile"}},
	} {
		if got, _ := collect(t, Options{Roots: tc.roots}); !slices.Equal(rels(got), tc.want) {
			t.Errorf("roots %v: selected %v, want %v", tc.roots, rels(got), tc.want)
		}
	}
}

func TestWalkKeepsOutsideRootsApart(t *testing.T) {
	a := writeTree(t, map[string]string{"Dockerfile": "x"})
	b := writeTree(t, map[string]string{"Dockerfile": "x"})
	if got, _ := collect(t, Options{Roots: []string{a, b}}); len(got) != 2 {
		t.Errorf("selected %v, want one Dockerfile per root", rels(got))
	}
}

func TestExcludePatterns(t *testing.T) {
	for _, tc := range []struct {
		pattern, rel string
		want         bool
	}{
		{"testdata", "a/testdata", true},
		{"testdata/", "a/testdata", true},
		{"testdata", "a/testdata2", false},
		{"*.min.js", "a/b/app.min.js", true},
		{"deploy/*.yaml", "deploy/a.yaml", true},
		{"deploy/*.yaml", "x/deploy/a.yaml", false},
		{"**/*.min.js", "app.min.js", true},
		{"**/deploy/*.yaml", "deploy/a.yaml", true},
		{"**/deploy/*.yaml", "x/y/deploy/a.yaml", true},
		{"**/deploy/*.yaml", "x/y/deploy/z/a.yaml", false},
		{"*", ".", false},
	} {
		if got := newMatcher([]string{tc.pattern}).match(tc.rel); got != tc.want {
			t.Errorf("pattern %q on %q = %v, want %v", tc.pattern, tc.rel, got, tc.want)
		}
	}
}

func TestReadSizes(t *testing.T) {
	const limit = 3 * sniffBytes
	for _, size := range []int{0, 1, sniffBytes - 1, sniffBytes, sniffBytes + 1, limit - 1, limit, limit + 1, 2 * limit} {
		body := strings.Repeat("x", size)
		root := writeTree(t, map[string]string{"f": body})
		got, _ := collect(t, Options{Roots: []string{root}, MaxFileBytes: limit})
		f := got["f"]
		if want := body[:min(size, limit)]; string(f.Content) != want || f.Truncated != (size > limit) {
			t.Errorf("size %d: read %d bytes, truncated=%v", size, len(f.Content), f.Truncated)
		}
	}
}
