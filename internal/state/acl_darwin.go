package state

import (
	"os"
	"sync"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

const directoryHandleFlags = unix.O_EVTONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

var loadACL = sync.OnceValues(func() (api *nativeACL, err error) {
	// Symbol/loader failures must reach the CLI's sanitized error handling.
	defer func() {
		if recover() != nil {
			api, err = nil, errACL
		}
	}()
	handle, loadErr := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if loadErr != nil {
		return nil, errACL
	}
	success := false
	defer func() {
		if !success {
			_ = purego.Dlclose(handle)
		}
	}()
	api = &nativeACL{}
	for _, binding := range []struct {
		name   string
		target any
	}{
		{"acl_get_fd_np", &api.getFD}, {"acl_free", &api.free}, {"acl_valid", &api.valid},
		{"acl_get_entry", &api.entry}, {"acl_get_tag_type", &api.tag},
		{"acl_get_permset_mask_np", &api.perms}, {"acl_get_flagset_np", &api.flagset},
		{"acl_get_flag_np", &api.flag}, {"__error", &api.errno},
	} {
		symbol, lookupErr := purego.Dlsym(handle, binding.name)
		if lookupErr != nil {
			return nil, errACL
		}
		purego.RegisterFunc(binding.target, symbol)
	}
	// Keep the library loaded for the process lifetime: registered functions
	// must not outlive their code. There are no native pointers into Go memory.
	success = true
	return api, nil
})

func checkFileACL(file *os.File, private bool) error {
	if err := checkMountOwnership(file, darwinOwnership); err != nil {
		return err
	}
	api, err := loadACL()
	if err != nil {
		return errACL
	}
	return inspectNativeACL(file, private, api)
}

func checkDirACL(dir *os.Root, private bool) error {
	// O_EVTONLY permits descriptor metadata checks on traverse-only ancestors.
	file, err := dir.OpenFile(".", unix.O_EVTONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return errACL
	}
	defer func() { _ = file.Close() }()
	return checkFileACL(file, private)
}

// Inspect the opened object itself: a descendant may cross onto another volume.
func darwinOwnership(fd int) (bool, error) {
	return ownershipFromStatfs(fd, unix.Fstatfs)
}

func ownershipFromStatfs(fd int, statfs func(int, *unix.Statfs_t) error) (bool, error) {
	var metadata unix.Statfs_t
	if err := statfs(fd, &metadata); err != nil {
		return false, err
	}
	return metadata.Flags&unix.MNT_IGNORE_OWNERSHIP == 0, nil
}
