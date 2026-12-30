//go:build unix

package linuxpersist

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func image(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"etc/cron.d", "etc/systemd/system", "lib/systemd/system"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func write(t *testing.T, body string, elem ...string) string {
	t.Helper()
	p := filepath.Join(elem...)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func link(t *testing.T, target string, elem ...string) {
	t.Helper()
	if err := os.Symlink(target, filepath.Join(elem...)); err != nil {
		t.Fatal(err)
	}
}

func scanImage(t *testing.T, dir string) *sink {
	t.Helper()
	c := FromImage(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s := &sink{}
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, s) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("collector blocked")
	}
	return s
}

func TestImageLinksResolveInsideTheImage(t *testing.T) {
	outside := write(t, "* * * * * root /tmp/outside\n", t.TempDir(), "job")
	dir := image(t)
	link(t, outside, dir, "etc/cron.d/escape")
	link(t, "../../../../../../.."+outside, dir, "etc/cron.d/climb")
	write(t, "[Service]\nExecStart=/tmp/x\n", dir, "lib/systemd/system/a.service")
	link(t, "/lib/systemd/system/a.service", dir, "etc/systemd/system/a.service")

	s := scanImage(t, dir)
	if len(s.f) != 1 || s.f[0].Location.Path != "/etc/systemd/system/a.service" {
		t.Errorf("findings = %+v, want only the unit inside the image", s.f)
	}
}

func TestImageSymlinkLoop(t *testing.T) {
	dir := image(t)
	link(t, "b", dir, "etc/cron.d/a")
	link(t, "a", dir, "etc/cron.d/b")
	if s := scanImage(t, dir); len(s.d) != 2 {
		t.Errorf("gaps = %+v, want one per link", s.d)
	}
}

func TestIrregularFilesAreNotOpened(t *testing.T) {
	dir := image(t)
	if err := syscall.Mkfifo(filepath.Join(dir, "etc/cron.d/0fifo"), 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	write(t, "* * * * * root /tmp/x\n", dir, "etc/cron.d/job")
	if s := scanImage(t, dir); len(s.f) != 1 {
		t.Errorf("findings = %+v, want the job after the fifo", s.f)
	}
}

func TestMaskedUnitIsNotWritable(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(t, "/dev/null", dir, "etc/systemd/system/masked.service")
	s := &sink{}
	if err := FromFS(os.DirFS(dir)).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if len(s.f) != 0 {
		t.Errorf("masked unit flagged: %+v", s.f)
	}
}

func TestImageRejectsInvalidPath(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := (imageFS{root}).Open("../x"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("err = %v, want ErrInvalid", err)
	}
}
