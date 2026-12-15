package state

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinOwnershipFlags(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint32
		err   error
		safe  bool
	}{
		{"ownership enforced", unix.MNT_RDONLY, nil, true},
		{"ownership ignored", unix.MNT_IGNORE_OWNERSHIP | unix.MNT_RDONLY, nil, false},
		{"statfs failure", 0, errors.New("NONSECRET native failure"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			safe, err := ownershipFromStatfs(42, func(fd int, info *unix.Statfs_t) error {
				if fd != 42 {
					t.Fatal("wrong anchored descriptor")
				}
				info.Flags = tc.flags
				return tc.err
			})
			if safe != tc.safe || (err != nil) != (tc.err != nil) {
				t.Fatal("incorrect native mount decision")
			}
		})
	}
}
