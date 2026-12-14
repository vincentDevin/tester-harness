package preflight

import (
	"errors"
	"io/fs"

	"tester-harness/internal/instancekey"
)

// checkInstanceKey reports the instance key, which signs what the instance
// asserts about its audit log. The harness generates it at its first start; a
// key file it cannot read stops the harness.
func checkInstanceKey(path string) Check {
	const name = "instance-key"
	key, err := instancekey.Read(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Check{Name: name, Status: StatusOK, Detail: "none yet; generated at " + path + " on first start"}
	case err != nil:
		return Check{
			Name:   name,
			Status: StatusFail,
			Detail: err.Error(),
			Remedy: "restore the key file from a backup; a new key cannot vouch for what the old one signed",
		}
	}
	return Check{Name: name, Status: StatusOK, Detail: key.ID + " (" + path + ")"}
}
