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

// Walk with metadata handles: traversing an ancestor must not require listing
// it. All native operations are relative to verified, no-follow descriptors.
func openStateRoot(path string) (*os.Root, error) {
	fd, err := unix.Open("/", directoryHandleFlags, 0)
	if err != nil {
		return nil, err
	}
	current := os.NewFile(uintptr(fd), "/")
	defer func() { _ = current.Close() }()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, part := range parts {
		if err := outsideGitFD(current); err != nil {
			return nil, err
		}
		parentInfo, err := current.Stat()
		if err != nil {
			return nil, err
		}
		if parentInfo.Mode().Perm()&0022 != 0 && parentInfo.Mode()&fs.ModeSticky == 0 {
			return nil, PathError("State directory cannot traverse a shared writable directory without the sticky bit.")
		}
		if err := checkFileACL(current, false); err != nil {
			return nil, err
		}
		created, raced := false, false
		childFD, err := unix.Openat(int(current.Fd()), part, directoryHandleFlags, 0)
		if errors.Is(err, fs.ErrNotExist) {
			mkdirErr := unix.Mkdirat(int(current.Fd()), part, 0700)
			if mkdirErr != nil && !errors.Is(mkdirErr, fs.ErrExist) {
				return nil, mkdirErr
			}
			created, raced = mkdirErr == nil, errors.Is(mkdirErr, fs.ErrExist)
			childFD, err = unix.Openat(int(current.Fd()), part, directoryHandleFlags, 0)
		}
		if err != nil {
			return nil, err
		}
		next := os.NewFile(uintptr(childFD), part)
		err = func() error {
			info, err := next.Stat()
			if err != nil {
				return err
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !info.IsDir() || !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
				return PathError("State directory must use real directories owned by root or the current user.")
			}
			// Verify the entry after opening, before any new-directory chmod. EEXIST
			// never authorizes normalization of somebody else's existing directory.
			var entry unix.Stat_t
			if err := unix.Fstatat(int(current.Fd()), part, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return err
			}
			if uint64(entry.Dev) != uint64(stat.Dev) || entry.Ino != stat.Ino || entry.Mode&unix.S_IFMT != unix.S_IFDIR {
				return errACL
			}
			private := created || raced || index == len(parts)-1
			if err := checkFileACL(next, private); err != nil {
				return err
			}
			if created {
				file, err := openDirectoryRead(next)
				if err != nil {
					return err
				}
				err = normalizeNewDirFile(file, info)
				_ = file.Close()
				if err != nil {
					return err
				}
			} else if private && !safe(info, true) {
				return PathError("State directory must be owner-only (0700).")
			}
			// Confirm entries left by interrupted mkdir too; a writable, unreadable
			// parent cannot bypass this check just because its child already exists.
			return syncAncestor(current, parentInfo, created)
		}()
		if err != nil {
			_ = next.Close()
			return nil, err
		}
		_ = current.Close()
		current = next
	}
	if err := outsideGitFD(current); err != nil {
		return nil, err
	}
	// Open the final private directory for os.Root operations, then verify that
	// opened handle against the anchored walk. No secret is accessed through a
	// pathname check followed by an unchecked reopen.
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	expected, expectedErr := current.Stat()
	actual, actualErr := root.Stat(".")
	if expectedErr != nil || actualErr != nil || !os.SameFile(expected, actual) || !safe(actual, true) {
		_ = root.Close()
		return nil, errACL
	}
	if err := checkDirACL(root, true); err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

func outsideGitFD(dir *os.File) error {
	var info unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), ".git", &info, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, fs.ErrNotExist) {
		return PathError("State directory must be outside Git checkouts.")
	}
	return nil
}

func openDirectoryRead(dir *os.File) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "."), nil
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
	if err := checkFileACL(lock, true); err != nil {
		s.Close()
		return nil, err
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
	if err := checkDirACL(current, true); err != nil {
		_ = current.Close()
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
		created := false
		if create {
			mkdirErr := current.Mkdir(part, 0700)
			created = mkdirErr == nil
			if mkdirErr != nil && !errors.Is(mkdirErr, fs.ErrExist) {
				_ = current.Close()
				return nil, mkdirErr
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
		if !created && !safe(info, true) {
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
		if created {
			if err := normalizeNewDir(next, info); err != nil {
				_ = next.Close()
				return nil, err
			}
		}
		if err := checkDirACL(next, true); err != nil {
			_ = next.Close()
			return nil, err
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
	file, err := dir.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	actual, err := file.Stat()
	if err != nil || !safe(actual, false) || !os.SameFile(info, actual) {
		return errACL
	}
	return checkFileACL(file, true)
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
	if err := checkFileACL(file, true); err != nil {
		return nil, err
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
		info, statErr := file.Stat()
		if statErr != nil || !safe(info, false) {
			err = errACL
		} else {
			err = checkFileACL(file, true)
		}
	}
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

// Only a successful mkdir grants permission to normalize inherited mode bits.
func normalizeNewDir(dir *os.Root, expected fs.FileInfo) error {
	file, err := dir.OpenFile(".", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return normalizeNewDirFile(file, expected)
}

func normalizeNewDirFile(file *os.File, expected fs.FileInfo) error {
	info, err := file.Stat()
	if err != nil || !os.SameFile(expected, info) || !info.IsDir() {
		return errACL
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return errACL
	}
	if err := checkFileACL(file, true); err != nil {
		return err
	}
	if err := file.Chmod(0700); err != nil {
		return err
	}
	info, err = file.Stat()
	if err != nil || !safe(info, true) {
		return errACL
	}
	return nil
}

func syncAncestor(dir *os.File, info fs.FileInfo, created bool) error {
	file, err := openDirectoryRead(dir)
	if err == nil {
		err = file.Sync()
		_ = file.Close()
	}
	if !created && errors.Is(err, fs.ErrPermission) && !couldWrite(info) {
		return nil
	}
	return err
}

// Treat ACL-masked group writes, root and unknown metadata conservatively.
// Darwin's ACL trust check has already excluded positive write grants here.
func couldWrite(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || os.Geteuid() == 0 {
		return true
	}
	if stat.Uid == uint32(os.Geteuid()) {
		return info.Mode().Perm()&0200 != 0
	}
	// Group mode is also the POSIX ACL mask on Linux. Without resolving
	// named ACL subjects, any group/other write bit is potentially effective.
	return info.Mode().Perm()&0022 != 0
}
