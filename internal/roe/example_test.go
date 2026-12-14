package roe_test

import (
	"fmt"

	"tester-harness/internal/roe"
)

func ExampleParse() {
	doc, err := roe.Parse([]byte(`{
		"schema_version": 3,
		"scope": {"hostnames": ["app.example.com"]},
		"tools": [{"match_type": "tool", "pattern": "nmap", "action": "allow", "reason": "signed plan"}]
	}`))
	if err != nil {
		panic(err)
	}
	scope, err := doc.ParsedScope()
	if err != nil {
		panic(err)
	}
	fmt.Println(doc.SchemaVersion, scope.Hostnames[0], doc.Tools[0].Action, doc.Tools[0].Pattern)
	// Output:
	// 3 app.example.com allow nmap
}
