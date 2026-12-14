package state

import (
	"errors"
	"os"
	"testing"
)

func TestMountOwnershipPolicy(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "descriptor")
	if err != nil {
		t.Fatal("fixture creation failed")
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error("fixture cleanup failed")
		}
	})
	for _, tc := range []struct {
		name     string
		enforced bool
		err      error
		accepted bool
	}{
		{"safe", true, nil, true},
		{"ownership disabled", false, nil, false},
		{"query failed", true, errors.New("NONSECRET native failure"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkMountOwnership(file, func(fd int) (bool, error) {
				if fd != int(file.Fd()) {
					t.Fatal("query used wrong descriptor")
				}
				return tc.enforced, tc.err
			})
			if (err == nil) != tc.accepted {
				t.Fatal("unsafe mount policy decision")
			}
			if err != nil && err.Error() != "Unable to confirm storage volume ownership enforcement." {
				t.Fatal("unsanitized mount diagnostic")
			}
		})
	}
}
