package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// TestToolConfigOpsecYAML pins the per-tool opsec metadata yaml tags (B2): a
// tool file may carry an optional opsec block, and absence leaves Opsec nil.
func TestToolConfigOpsecYAML(t *testing.T) {
	withOpsec := `
name: ffuf
command: ffuf
enabled: true
description: web fuzzer
opsec:
  noise: "high"
  ua_flag: "-H"
  ua_template: "User-Agent: {ua}"
`
	var tc ToolConfig
	if err := yaml.Unmarshal([]byte(withOpsec), &tc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if tc.Opsec == nil {
		t.Fatal("Opsec is nil, want populated")
	}
	if tc.Opsec.Noise != "high" || tc.Opsec.UAFlag != "-H" || tc.Opsec.UATemplate != "User-Agent: {ua}" {
		t.Errorf("Opsec = %+v", tc.Opsec)
	}

	var bare ToolConfig
	if err := yaml.Unmarshal([]byte("name: x\ncommand: x\nenabled: true\ndescription: d\n"), &bare); err != nil {
		t.Fatalf("unmarshal bare: %v", err)
	}
	if bare.Opsec != nil {
		t.Errorf("bare tool Opsec = %+v, want nil", bare.Opsec)
	}
}

// TestRolePostureYAML pins the per-role opsec posture tag (B2).
func TestRolePostureYAML(t *testing.T) {
	var rc RoleConfig
	if err := yaml.Unmarshal([]byte("name: r\nopsec: stealth\nenabled: true\n"), &rc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rc.Opsec != "stealth" {
		t.Errorf("RoleConfig.Opsec = %q, want stealth", rc.Opsec)
	}
}
