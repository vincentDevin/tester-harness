//go:build windows

package main

import "os"

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.FindProcess(pid)
	return err == nil
}

func terminate(p *os.Process) error { return p.Kill() }
