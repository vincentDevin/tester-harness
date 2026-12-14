package redact_test

import (
	"fmt"

	"tester-harness/internal/config"
	"tester-harness/internal/redact"
)

func ExampleRedactor_MaskArgs() {
	r := redact.New([]config.ToolConfig{{
		Name:       "mysql",
		Parameters: []config.ParameterConfig{{Name: "password", Sensitive: true}},
	}})
	args := r.MaskArgs("mysql", map[string]any{"password": "hunter2", "user": "app"})
	fmt.Println(args["user"], args["password"])
	// Output:
	// app [REDACTED]
}

func ExampleRedactor_MaskText() {
	r := redact.New(nil)
	fmt.Println(r.MaskText("api_key=abc123 Authorization: Bearer s3cr3t"))
	// Output:
	// api_key=[REDACTED] Authorization: Bearer [REDACTED]
}
