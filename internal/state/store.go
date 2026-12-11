package state

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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

func Open(path string) (*Store, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("state directory must be absolute")
	}
	path = filepath.Clean(path)
	var missing []string
	ancestor := path
	for {
		info, err := os.Lstat(ancestor)
		if err == nil {
			if !info.IsDir() {
				return nil, errors.New("unsafe state directory")
			}
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		missing = append(missing, filepath.Base(ancestor))
		ancestor = filepath.Dir(ancestor)
	}
	real, err := filepath.EvalSymlinks(ancestor)
	if err != nil || real != ancestor {
		return nil, errors.New("state directory cannot traverse symlinks")
	}
	for cursor := ancestor; ; cursor = filepath.Dir(cursor) {
		if _, err := os.Lstat(filepath.Join(cursor, ".git")); !errors.Is(err, fs.ErrNotExist) {
			return nil, errors.New("state directory cannot be in a Git checkout")
		}
		if cursor == filepath.Dir(cursor) {
			break
		}
	}
	for i := len(missing) - 1; i >= 0; i-- {
		ancestor = filepath.Join(ancestor, missing[i])
		if err := os.Mkdir(ancestor, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		info, err := os.Lstat(ancestor)
		if err != nil || !safe(info, true) {
			return nil, errors.New("unsafe state directory")
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !safe(info, true) {
		return nil, errors.New("state directory must be owner-only (0700)")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		_ = root.Close()
		return nil, errors.New("state directory changed")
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
		return nil, errors.New("unsafe lock file")
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() { _ = s.lock.Close(); _ = s.root.Close() }

func (s *Store) parent(name string, create bool) (*os.Root, error) {
	if !filepath.IsLocal(name) || filepath.Clean(name) != name || name == "." {
		return nil, errors.New("invalid artifact path")
	}
	current, err := s.root.OpenRoot(".")
	if err != nil {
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
		}
		info, err := current.Lstat(part)
		if err != nil {
			_ = current.Close()
			return nil, err
		}
		if !safe(info, true) {
			_ = current.Close()
			return nil, errors.New("unsafe artifact directory")
		}
		next, err := current.OpenRoot(part)
		_ = current.Close()
		if err != nil {
			return nil, err
		}
		actual, err := next.Stat(".")
		if err != nil || !os.SameFile(info, actual) {
			_ = next.Close()
			return nil, errors.New("artifact directory changed")
		}
		current = next
	}
	return current, nil
}

func inspect(dir *os.Root, name string) error {
	info, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if !safe(info, false) {
		return errors.New("unsafe artifact file")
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
		return nil, errors.New("unsafe state file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 1<<20))
	if err != nil {
		return nil, err
	}
	var record State
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) == 1<<20 || decoder.Decode(&record) != nil || decoder.Decode(new(any)) != io.EOF || !record.valid() {
		return nil, errors.New("invalid state; preserve it for recovery")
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
	_, err = file.Write(raw)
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
		return nil
	} else if err != nil {
		return err
	}
	if err := dir.Remove(name); err != nil {
		return err
	}
	return syncDir(dir)
}
