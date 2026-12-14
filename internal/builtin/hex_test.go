package builtin

import "encoding/hex"

// hexOK reports whether s is a 64-character hex digest.
func hexOK(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil && len(s) == 64
}
