package config

import (
	"fmt"
	"sync"
	"testing"
)

// TestConfigRolesConcurrentAccess exercises the Roles accessors from
// many goroutines at once — the production shape where UI role edits run
// concurrently with agent-loop / fan-out / MCP-connect reads. It must run clean
// under `go test -race`. This is the guard that pins rolesMu in place: reverting
// any accessor to a raw, unlocked map operation makes the race detector abort
// here with "concurrent map read and map write".
func TestConfigRolesConcurrentAccess(_ *testing.T) {
	// Roles left nil so SetRole also exercises its lazy map init.
	cfg := &Config{}

	const (
		writers = 4
		readers = 6
		iters   = 500
	)

	var wg sync.WaitGroup
	wg.Add(writers + readers)

	for w := 0; w < writers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				name := fmt.Sprintf("role%d", i%8)
				cfg.SetRole(name, RoleConfig{
					Name:    name,
					Enabled: i%2 == 0,
					Tools:   []string{"nmap", "ffuf"},
					Skills:  []string{"recon"},
					TargetContext: RoleTargetContextConfig{
						Categories: []string{"findings"},
					},
				})
				if i%5 == 0 {
					cfg.DeleteRoleEntry(name)
				}
			}
		}()
	}

	for r := 0; r < readers; r++ {
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				for _, role := range cfg.RolesSnapshot() {
					_ = role.Enabled
					_ = len(role.Tools)
				}
				_, _ = cfg.GetRole("role3")
				_ = cfg.RoleTools("role3")
				_ = cfg.RoleTargetContext("role3")
			}
		}()
	}

	wg.Wait()
}
