package linuxpersist

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// maxLinks matches the kernel's own limit on symlinks followed in one lookup.
const maxLinks = 40

// imageFS reads a mounted filesystem the way a process chrooted into it would.
// Unit files are routinely absolute symlinks (/lib/systemd/system/x.service),
// which os.DirFS would follow into the machine doing the triage. Links are
// resolved here against the image root instead, and os.Root guarantees that
// nothing outside it is opened.
type imageFS struct {
	root *os.Root
}

// Open implements fs.FS.
func (i imageFS) Open(name string) (fs.File, error) {
	p, err := i.resolve("open", name)
	if err != nil {
		return nil, err
	}
	return i.root.Open(filepath.FromSlash(p))
}

// Stat implements fs.StatFS. Going through Open would block on a FIFO.
func (i imageFS) Stat(name string) (fs.FileInfo, error) {
	p, err := i.resolve("stat", name)
	if err != nil {
		return nil, err
	}
	return i.root.Lstat(filepath.FromSlash(p))
}

// resolve returns name with every symlink in it replaced by its target.
func (i imageFS) resolve(op, name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	done, todo, links := ".", strings.Split(name, "/"), 0
	for len(todo) > 0 {
		part := todo[0]
		todo = todo[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			done = path.Dir(done) // "." stays ".", as "/.." is "/"
			continue
		}
		next := path.Join(done, part)
		info, err := i.root.Lstat(filepath.FromSlash(next))
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			done = next
			continue
		}
		if links++; links > maxLinks {
			return "", &fs.PathError{Op: op, Path: name, Err: fmt.Errorf("more than %d symlinks", maxLinks)}
		}
		target, err := i.root.Readlink(filepath.FromSlash(next))
		if err != nil {
			return "", err
		}
		target = filepath.ToSlash(target)
		if strings.HasPrefix(target, "/") {
			done = "."
		}
		todo = append(strings.Split(target, "/"), todo...)
	}
	return done, nil
}
