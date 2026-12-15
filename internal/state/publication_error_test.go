package state

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExclusiveRenameErrorPolicy(t *testing.T) {
	for _, errno := range []error{unix.ENOTSUP, unix.EOPNOTSUPP, unix.ENOSYS, unix.EINVAL} {
		err := exclusiveRenameError(fmt.Errorf("exclusive rename: %w", errno))
		var pathError PathError
		if !errors.As(err, &pathError) || !strings.Contains(err.Error(), "atomic no-replace") {
			t.Fatal("unsupported exclusive rename lost actionable storage diagnostic")
		}
	}
	for _, err := range []error{nil, unix.EEXIST, unix.EIO, unix.EACCES} {
		if exclusiveRenameError(err) != err {
			t.Fatal("operational error or winner classification changed")
		}
	}
}
