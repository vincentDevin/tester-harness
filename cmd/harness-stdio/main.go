// Command harness-stdio runs the MCP toolserver over stdio, serving a single
// client on stdin/stdout for editors and MCP hosts that launch the server as
// a subprocess.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"tester-harness/internal/serve"
)

func main() { os.Exit(run()) }

func run() int {
	cfgPath := flag.String("config", "config.yaml", "path to config.yaml")
	flag.Parse()

	h, err := serve.Setup(context.Background(), *cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "harness-stdio: setup failed: %v\n", err)
		return 1
	}
	defer h.Close()

	if err := h.Server.HandleStdio(); err != nil && !isCleanShutdown(err) {
		fmt.Fprintf(os.Stderr, "harness-stdio: serve failed: %v\n", err)
		return 1
	}
	return 0
}

func isCleanShutdown(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, context.Canceled) ||
		strings.Contains(err.Error(), "EOF")
}
