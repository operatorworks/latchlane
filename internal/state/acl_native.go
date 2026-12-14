package state

import (
	"errors"
	"os"
	"runtime"
	"syscall"
)

// Darwin's public opaque ACL API uses 32-bit C ints/enums and pointer-sized
// handles. No kernel ACL structures are interpreted here. See Apple's Libc
// include/sys/acl.h, posix1e/acl_{file,entry,perm}.c and gen/filesec.c.
type nativeACL struct {
	getFD   func(int32, int32) uintptr
	free    func(uintptr) int32
	valid   func(uintptr) int32
	entry   func(uintptr, int32, *uintptr) int32
	tag     func(uintptr, *int32) int32
	perms   func(uintptr, *uint64) int32
	flagset func(uintptr, *uintptr) int32
	flag    func(uintptr, int32) int32
	errno   func() *int32
}

var errACL = PathError("Unable to confirm safe storage ACL permissions.")

const (
	aclExtended               = 0x100
	aclAllow                  = 1
	aclDeny                   = 2
	aclMaxEntries             = 128
	aclKnownEntryFlags int32  = 1<<4 | 1<<5 | 1<<6 | 1<<7 | 1<<8
	aclKnownPerms      uint64 = 0x3ffe | 1<<20
	aclAncestorPerms   uint64 = 1<<1 | 1<<3 | 1<<7 | 1<<9 | 1<<11 | 1<<20
)

func aclGrantSafe(tag int32, perms uint64, inheritable, private bool) bool {
	if perms & ^aclKnownPerms != 0 {
		return false
	}
	switch tag {
	case aclDeny:
		return true
	case aclAllow:
		return !private && !inheritable && perms & ^aclAncestorPerms == 0
	default:
		return false
	}
}

func inspectNativeACL(file *os.File, private bool, api *nativeACL) (err error) {
	if api == nil {
		return errACL
	}
	// errno is thread-local. Keep every native call and errno access on this
	// thread; the errno pointer must never escape this scope.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ep := api.errno()
	if ep == nil {
		return errACL
	}
	*ep = 0
	acl := api.getFD(int32(file.Fd()), aclExtended)
	runtime.KeepAlive(file)
	if acl == 0 {
		// filesec_get_property(FILESEC_ACL) explicitly sets ENOENT for absence.
		// Zero/ENOTSUP/permission/I/O failures do not establish absence.
		if syscall.Errno(*ep) == syscall.ENOENT {
			return nil
		}
		return errACL
	}
	defer func() {
		if api.free(acl) != 0 {
			err = errors.Join(err, errACL)
		}
	}()
	if api.valid(acl) != 0 {
		return errACL
	}
	selector := int32(0) // ACL_FIRST_ENTRY; ACL_NEXT_ENTRY is -1 on Darwin.
	for count := 0; count <= aclMaxEntries; count++ {
		var entry uintptr
		*ep = 0
		result := api.entry(acl, selector, &entry)
		if result == -1 && syscall.Errno(*ep) == syscall.EINVAL {
			// On a validated, immutable native ACL with a valid selector, Darwin's
			// EINVAL is the documented implementation's end-of-entries indication.
			return nil
		}
		if result != 0 || entry == 0 || count == aclMaxEntries {
			return errACL
		}
		selector = -1
		var tag int32
		var perms uint64
		var flags uintptr
		if api.tag(entry, &tag) != 0 || api.perms(entry, &perms) != 0 || api.flagset(entry, &flags) != 0 || flags == 0 {
			return errACL
		}
		// Apple's acl_get_flag_np accepts a bitmask. Reject any flag bits whose
		// meaning is unknown, including on deny entries.
		if api.flag(flags, ^aclKnownEntryFlags) != 0 {
			return errACL
		}
		inheritable := false
		for _, flag := range []int32{1 << 5, 1 << 6, 1 << 8} {
			switch api.flag(flags, flag) {
			case 0:
			case 1:
				inheritable = true
			default:
				return errACL
			}
		}
		if !aclGrantSafe(tag, perms, inheritable, private) {
			return errACL
		}
	}
	return errACL
}
