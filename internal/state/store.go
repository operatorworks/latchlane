package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type Store struct {
	root *os.Root
	lock *os.File
	Path string
}

func safe(info fs.FileInfo, dir bool) bool {
	expected := fs.FileMode(0600)
	if dir {
		expected = 0700
	}
	if info.IsDir() != dir || (!dir && !info.Mode().IsRegular()) || info.Mode().Perm() != expected ||
		info.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && (dir || stat.Nlink == 1)
}

type PathError string

func (e PathError) Error() string { return string(e) }

const ErrInvalidState = PathError("Invalid state. Preserve it for recovery.")

func openStateRoot(path string) (*os.Root, error) {
	current, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer func() {
		if current != nil {
			_ = current.Close()
		}
	}()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, part := range parts {
		if _, err := current.Lstat(".git"); !errors.Is(err, fs.ErrNotExist) {
			return nil, PathError("State directory must be outside Git checkouts.")
		}
		parentInfo, err := current.Stat(".")
		if err != nil {
			return nil, err
		}
		if parentInfo.Mode().Perm()&0022 != 0 && parentInfo.Mode()&fs.ModeSticky == 0 {
			return nil, PathError("State directory cannot traverse a shared writable directory without the sticky bit.")
		}
		info, err := current.Lstat(part)
		if errors.Is(err, fs.ErrNotExist) {
			if err := current.Mkdir(part, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
				return nil, err
			}
			info, err = current.Lstat(part)
			if err != nil || !safe(info, true) {
				return nil, PathError("New state directories must be owner-only (0700).")
			}
		}
		if err != nil {
			return nil, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
			return nil, PathError("State directory must use real directories owned by root or the current user.")
		}
		if index == len(parts)-1 && !safe(info, true) {
			return nil, PathError("State directory must be owner-only (0700).")
		}
		next, err := current.OpenRoot(part)
		if err != nil {
			return nil, err
		}
		actual, err := next.Stat(".")
		if err != nil || !os.SameFile(info, actual) {
			_ = next.Close()
			return nil, PathError("State directory changed during open.")
		}
		// Confirm every path entry, including entries left by a failed prior open.
		if err := syncDir(current); err != nil {
			_ = next.Close()
			return nil, err
		}
		_ = current.Close()
		current = next
	}
	if _, err := current.Lstat(".git"); !errors.Is(err, fs.ErrNotExist) {
		return nil, PathError("State directory must be outside Git checkouts.")
	}
	root := current
	current = nil
	return root, nil
}

func Open(path string) (*Store, error) {
	for _, part := range strings.Split(path, string(filepath.Separator)) {
		if strings.EqualFold(part, ".git") {
			return nil, PathError("State directory must be outside Git checkouts.")
		}
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) == "/" {
		return nil, PathError("State directory must be an absolute path below the filesystem root.")
	}
	if filepath.Clean(path) != path {
		return nil, PathError("State directory must use a canonical absolute path.")
	}
	root, err := openStateRoot(path)
	if err != nil {
		return nil, err
	}
	lock, err := root.OpenFile(".lock", os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	s := &Store{root, lock, path}
	li, err := lock.Stat()
	if err != nil || !safe(li, false) {
		s.Close()
		return nil, PathError("State lock must be an owner-only regular file (0600).")
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		s.Close()
		return nil, err
	}
	// A locked open is the recovery boundary for every state read or retry.
	// In particular, a previous rename may have succeeded before its fsync failed.
	if err := syncDir(root); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() { _ = s.lock.Close(); _ = s.root.Close() }

func (s *Store) parent(name string, create bool) (*os.Root, error) {
	if !filepath.IsLocal(name) || filepath.Clean(name) != name || name == "." {
		return nil, PathError("Invalid artifact path.")
	}
	for _, part := range strings.Split(name, string(filepath.Separator)) {
		if strings.EqualFold(part, ".git") {
			return nil, PathError("Invalid artifact path.")
		}
	}
	current, err := s.root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	if err := outsideGit(current); err != nil {
		_ = current.Close()
		return nil, err
	}
	dir := filepath.Dir(name)
	if dir == "." {
		return current, nil
	}
	for _, part := range strings.Split(dir, string(filepath.Separator)) {
		if create {
			if err := current.Mkdir(part, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
				_ = current.Close()
				return nil, err
			}
			if err := syncDir(current); err != nil {
				_ = current.Close()
				return nil, err
			}
		}
		info, err := current.Lstat(part)
		if err != nil {
			_ = current.Close()
			return nil, err
		}
		if !safe(info, true) {
			_ = current.Close()
			return nil, PathError("Artifact directories must be owner-only (0700).")
		}
		next, err := current.OpenRoot(part)
		_ = current.Close()
		if err != nil {
			return nil, err
		}
		actual, err := next.Stat(".")
		if err != nil || !os.SameFile(info, actual) {
			_ = next.Close()
			return nil, PathError("Artifact directory changed during open.")
		}
		current = next
		if err := outsideGit(current); err != nil {
			_ = current.Close()
			return nil, err
		}
	}
	return current, nil
}

func outsideGit(dir *os.Root) error {
	if _, err := dir.Lstat(".git"); !errors.Is(err, fs.ErrNotExist) {
		return PathError("Artifact directory must be outside Git checkouts.")
	}
	return nil
}

func inspect(dir *os.Root, name string) error {
	info, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if !safe(info, false) {
		return PathError("State artifacts must be owner-only regular files (0600).")
	}
	return nil
}

func (s *Store) Load() (*State, error) {
	if err := inspect(s.root, "state.json"); err != nil {
		return nil, err
	}
	file, err := s.root.OpenFile("state.json", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !safe(info, false) {
		return nil, PathError("State must be an owner-only regular file (0600).")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 1<<20))
	if err != nil {
		return nil, err
	}
	var record State
	if len(raw) == 1<<20 || jsonv2.Unmarshal(raw, &record, jsonv2.RejectUnknownMembers(true)) != nil || !record.valid() {
		return nil, ErrInvalidState
	}
	return &record, nil
}

func (s *Store) Save(record *State) error {
	if !record.valid() {
		return errors.New("refusing inconsistent state")
	}
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	return s.Write("state.json", append(raw, '\n'), false)
}

func (s *Store) Write(name string, raw []byte, exclusive bool) error {
	dir, err := s.parent(name, true)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	name = filepath.Base(name)
	if err := inspect(dir, name); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return err
		}
		if exclusive {
			return fs.ErrExist
		}
	}
	temp := ".latchlane-" + hex.EncodeToString(randomSuffix())
	file, err := dir.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Remove(temp) }()
	err = file.Chmod(0600)
	if err == nil {
		_, err = file.Write(raw)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	if exclusive {
		err = dir.Link(temp, name)
	} else {
		err = dir.Rename(temp, name)
	}
	if err != nil {
		return err
	}
	if exclusive {
		if err := dir.Remove(temp); err != nil {
			return err
		}
	}
	return syncDir(dir)
}

func randomSuffix() []byte {
	suffix := make([]byte, 16)
	_, _ = rand.Read(suffix)
	return suffix
}

func syncDir(dir *os.Root) error {
	file, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return file.Sync()
}

func (s *Store) Remove(name string) error {
	dir, err := s.parent(name, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	name = filepath.Base(name)
	if err := inspect(dir, name); errors.Is(err, fs.ErrNotExist) {
		return syncDir(dir)
	} else if err != nil {
		return err
	}
	if err := dir.Remove(name); err != nil {
		return err
	}
	return syncDir(dir)
}
