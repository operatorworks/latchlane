package state

import (
	"os"
	"syscall"
	"testing"
)

func TestACLGrantPolicy(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		tag                    int32
		perms                  uint64
		inherit, private, safe bool
	}{
		{"home deny-delete", aclDeny, 1 << 4, false, true, true},
		{"private read grant", aclAllow, 1 << 1, false, true, false},
		{"private owner grant conservatively denied", aclAllow, 1 << 2, false, true, false},
		{"ancestor read and search", aclAllow, 1<<1 | 1<<3, false, false, true},
		{"ancestor write", aclAllow, 1 << 2, false, false, false},
		{"ancestor replace", aclAllow, 1 << 6, false, false, false},
		{"ancestor change security", aclAllow, 1 << 12, false, false, false},
		{"ancestor inherited read", aclAllow, 1 << 1, true, false, false},
		{"unknown tag", 3, 0, false, true, false},
		{"unknown permission", aclDeny, 1 << 63, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if aclGrantSafe(tc.tag, tc.perms, tc.inherit, tc.private) != tc.safe {
				t.Fatal("incorrect ACL permission policy")
			}
		})
	}
}

func TestNativeACLErrors(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "descriptor")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	for _, scenario := range []string{"absent", "empty", "deny", "allow", "zero errno", "permission", "unsupported", "invalid", "entry error", "unexpected result", "tag error", "perms error", "flags error", "flag error", "unknown flag", "free error", "too many", "nil errno"} {
		t.Run(scenario, func(t *testing.T) {
			var errno int32
			freed, entries := 0, 0
			api := &nativeACL{
				errno: func() *int32 {
					if scenario == "nil errno" {
						return nil
					}
					return &errno
				},
				getFD: func(fd, typ int32) uintptr {
					if fd != int32(file.Fd()) || typ != aclExtended {
						t.Fatal("wrong descriptor or ACL type")
					}
					switch scenario {
					case "absent":
						errno = int32(syscall.ENOENT)
						return 0
					case "zero errno":
						return 0
					case "permission":
						errno = int32(syscall.EACCES)
						return 0
					case "unsupported":
						errno = int32(syscall.ENOTSUP)
						return 0
					}
					return 1
				},
				free: func(uintptr) int32 {
					freed++
					if scenario == "free error" {
						return -1
					}
					return 0
				},
				valid: func(uintptr) int32 {
					if scenario == "invalid" {
						return -1
					}
					return 0
				},
				entry: func(acl uintptr, selector int32, entry *uintptr) int32 {
					if acl != 1 || entries == 0 && selector != 0 || entries > 0 && selector != -1 {
						t.Fatal("wrong iterator semantics")
					}
					entries++
					if scenario == "entry error" {
						errno = int32(syscall.EIO)
						return -1
					}
					if scenario == "unexpected result" {
						return 1
					}
					if scenario == "empty" || entries > 1 && scenario != "too many" {
						errno = int32(syscall.EINVAL)
						return -1
					}
					*entry = 2
					return 0
				},
				tag: func(_ uintptr, tag *int32) int32 {
					*tag = aclDeny
					if scenario == "allow" {
						*tag = aclAllow
					}
					if scenario == "tag error" {
						return -1
					}
					return 0
				},
				perms: func(_ uintptr, perms *uint64) int32 {
					*perms = 1 << 4
					if scenario == "perms error" {
						return -1
					}
					return 0
				},
				flagset: func(_ uintptr, flags *uintptr) int32 {
					*flags = 3
					if scenario == "flags error" {
						return -1
					}
					return 0
				},
				flag: func(_ uintptr, flag int32) int32 {
					if scenario == "unknown flag" && flag == ^aclKnownEntryFlags {
						return 1
					}
					if scenario == "flag error" {
						return -1
					}
					return 0
				},
			}
			err := inspectNativeACL(file, true, api)
			wantOK := scenario == "absent" || scenario == "empty" || scenario == "deny"
			if (err == nil) != wantOK {
				t.Fatal("native metadata failure permitted or benign ACL rejected")
			}
			wantFree := 1
			switch scenario {
			case "absent", "zero errno", "permission", "unsupported", "nil errno":
				wantFree = 0
			}
			if freed != wantFree {
				t.Fatal("native ACL allocation cleanup mismatch")
			}
		})
	}
	if inspectNativeACL(file, true, nil) == nil {
		t.Fatal("missing native loader accepted")
	}
}
