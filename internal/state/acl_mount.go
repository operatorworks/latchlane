package state

import "os"

// Darwin must establish ownership enforcement before trusting descriptor ACLs.
// The native query is injectable so failure and unsafe-volume policy can run
// in offline tests without mounting filesystems.
func checkMountOwnership(file *os.File, query func(int) (bool, error)) error {
	enforced, err := query(int(file.Fd()))
	if err != nil || !enforced {
		return PathError("Unable to confirm storage volume ownership enforcement.")
	}
	return nil
}
