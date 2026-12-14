package preflight

import (
	"os"
	"testing"
	"time"
)

// TestMain gives the database check room on a loaded CI database: these tests
// check its verdicts, not its speed.
func TestMain(m *testing.M) {
	dbCheckTimeout = 30 * time.Second
	os.Exit(m.Run())
}
