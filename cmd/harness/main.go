// Command harness runs the MCP toolserver over HTTP, exposing the /mcp
// endpoint (with optional bearer-token auth), a /healthz check and the
// embedded web UI, and starting the job scheduler. The -doctor flag runs
// environment preflight checks and exits.
package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"tester-harness/internal/config"
	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/preflight"
	"tester-harness/internal/serve"
	"tester-harness/internal/webui"
)

// noStore marks operator API responses as non-cacheable: a browser that cached
// a list would keep showing facts the harness has already changed.
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func main() { os.Exit(run()) }

func run() int {
	cfgPath := flag.String("config", "config.yaml", "path to config.yaml")
	doctor := flag.Bool("doctor", false, "run environment preflight checks and exit")
	flag.Parse()

	if *doctor {
		report := preflight.Run(context.Background(), *cfgPath)
		fmt.Print(report.String())
		if !report.OK() {
			return 1
		}
		return 0
	}

	// Refuse to start as root when the operator requires an unprivileged process
	// (HARNESS_REQUIRE_UNPRIVILEGED). Default is a warning in --doctor, not a block.
	if err := preflight.GuardStartup(preflight.RequireUnprivilegedEnv()); err != nil {
		fmt.Fprintf(os.Stderr, "harness: %v\n", err)
		return 1
	}

	ctx := context.Background()

	h, err := serve.Setup(ctx, *cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "harness: setup failed: %v\n", err)
		return 1
	}
	defer h.Close()

	if err := h.Scheduler.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "harness: scheduler start failed: %v\n", err)
		return 1
	}
	defer h.Scheduler.Stop()

	addr := listenAddr(*cfgPath)
	// The HTTP surfaces are never served unauthenticated: without
	// HARNESS_HTTP_TOKEN the admin token lives in a mode-0600 file.
	tokenFile := os.Getenv("HARNESS_TOKEN_FILE")
	if tokenFile == "" {
		tokenFile = serve.DefaultAdminTokenFile
	}
	token, generated, err := serve.ResolveAdminToken(os.Getenv("HARNESS_HTTP_TOKEN"), tokenFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "harness: cannot set up HTTP authentication: %v\n", err)
		return 1
	}
	if os.Getenv("HARNESS_HTTP_TOKEN") == "" {
		verb := "using"
		if generated {
			verb = "generated"
		}
		fmt.Fprintf(os.Stderr, "harness: HARNESS_HTTP_TOKEN not set; %s the admin token in %s (send it as \"Authorization: Bearer <token>\")\n", verb, tokenFile)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	// /mcp and /metrics accept the shared admin token OR a per-client th_ API key.
	// A valid key binds its role's tool-ACL onto the request context (which the MCP
	// connection reads on initialize); invalid credentials publish auth_failed.
	mux.Handle("/mcp", inboundAuth(token, h, http.HandlerFunc(h.Server.HandleHTTP)))
	if h.Metrics != nil {
		mux.Handle("/metrics", inboundAuth(token, h, h.Metrics))
	}
	// Non-MCP tool gateway (REST / OpenAPI / OpenAI-compatible). Same auth as
	// /mcp: a th_ key binds its role ACL + opsec posture; the gateway enforces
	// that ACL and runs every call through the same gated executor.
	if h.Gateway != nil {
		mux.Handle("/tools/v1/", inboundAuth(token, h, h.Gateway))
	}
	if h.API != nil {
		mux.Handle("/api/health", noStore(h.API))              // open liveness probe
		mux.Handle("/api/docs", webui.Docs())                  // open Swagger UI
		mux.Handle(webui.SwaggerUIPath, webui.SwaggerUI())     // its embedded files
		mux.Handle("/api/openapi.json", webui.OpenAPISpec())   // open spec
		mux.Handle("/api/", noStore(bearerAuth(token, h.API))) // the API, bearer-gated, never cached
	}
	// Operator dashboard. The shell is served open (browsers cannot attach a
	// bearer on navigation); its /api/ calls carry the token from the page.
	mux.Handle("/app/", webui.Handler())
	mux.HandleFunc("/app", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/app/", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/app/", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})

	// ReadHeaderTimeout bounds a client that opens a connection and dribbles
	// its headers; it doesn't touch long-lived MCP streams once they start.
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		fmt.Fprintf(os.Stderr, "harness: serving MCP on http://%s/mcp (auth=%v)\n", addr, token != "")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "harness: serve failed: %v\n", err)
			os.Exit(1)
		}
	}()

	<-stop
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(os.Stderr, "harness: graceful shutdown failed: %v\n", err)
	}
	return 0
}

func listenAddr(cfgPath string) string {
	const defaultAddr = ":8081"
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return defaultAddr
	}
	if cfg.MCP.Port == 0 {
		return defaultAddr
	}
	return net.JoinHostPort(cfg.MCP.Host, strconv.Itoa(cfg.MCP.Port))
}

func bearerAuth(token string, h http.Handler) http.Handler {
	if token == "" {
		return h
	}
	want := "Bearer " + token
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !subtleEqual(r.Header.Get("Authorization"), want) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// inboundAuth gates the inbound MCP transport (and /metrics): a request is
// admitted by the shared admin token OR a valid per-client th_ API key. A key's
// role (if any) is resolved to a tool-ACL and bound onto the request context so
// the MCP connection scopes the client to that role's tools. When neither an
// admin token nor key auth is configured the handler is served open (local dev).
func inboundAuth(token string, h *serve.Harness, next http.Handler) http.Handler {
	keyAuth := h.KeyManager != nil && h.KeyManager.Enabled()
	if token == "" && !keyAuth {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presented := presentedToken(r)
		if presented == "" {
			rejectAuth(w, r, h.Bus, "missing credential")
			return
		}
		var id mcp.ClientIdentity
		switch {
		case token != "" && subtleEqual(presented, token):
			id = mcp.ClientIdentity{Key: "admin", Name: "admin token"}
		case keyAuth && strings.HasPrefix(presented, execgate.APIKeyPrefix):
			key, ok := h.KeyManager.Validate(r.Context(), presented)
			if !ok {
				rejectAuth(w, r, h.Bus, "invalid credential")
				return
			}
			id = mcp.ClientIdentity{Key: "key:" + key.ID, Name: key.Name}
			if key.Role != "" && h.RoleToolsFor != nil {
				if tools := h.RoleToolsFor(key.Role); len(tools) > 0 {
					r = r.WithContext(mcp.WithDefaultToolACL(r.Context(), tools))
				}
			}
			// Bind the role's opsec posture name; each call resolves the
			// effective posture (strictest of role and engagement) from it.
			if key.Role != "" && h.RolePostureFor != nil {
				if name := h.RolePostureFor(key.Role); name != "" {
					r = r.WithContext(opsecprofile.WithRolePosture(r.Context(), name))
				}
			}
		default:
			rejectAuth(w, r, h.Bus, "invalid credential")
			return
		}
		if reason := refuseAgent(h, r, id); reason != "" {
			rejectAuth(w, r, h.Bus, reason)
			return
		}
		next.ServeHTTP(w, r.WithContext(mcp.WithClientIdentity(r.Context(), id)))
	})
}

// refuseAgent says why an authenticated request may not act as an agent, or
// "": the shared admin token because the accountability floor requires every
// agent to hold its own key, and a request on a live MCP session that presents
// another key than the one that opened it.
func refuseAgent(h *serve.Harness, r *http.Request, id mcp.ClientIdentity) string {
	agent := r.URL.Path == "/mcp" || strings.HasPrefix(r.URL.Path, "/tools/v1/")
	if agent && id.Key == "admin" && h.RequireClientKey {
		return "client_key_required"
	}
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" && r.URL.Path == "/mcp" && h.Server != nil {
		if bound, live := h.Server.SessionClientKey(sid); live && bound.Key != "" && bound.Key != id.Key {
			return "session_key_mismatch"
		}
	}
	return ""
}

// presentedToken extracts a bearer credential from the Authorization header, or
// the ?token= query fallback for SSE clients that cannot set headers on the GET.
func presentedToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); h != "" {
		if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
			return strings.TrimSpace(h[7:])
		}
		return strings.TrimSpace(h)
	}
	return strings.TrimSpace(r.URL.Query().Get("token"))
}

func rejectAuth(w http.ResponseWriter, r *http.Request, bus events.Bus, reason string) {
	if bus != nil {
		bus.Publish(events.ActivityEvent{
			Type:   events.TypeAuthFailed,
			Source: events.SourceSystem,
			Payload: map[string]any{
				"remote_addr": clientIP(r),
				"path":        r.URL.Path,
				"reason":      reason,
			},
		})
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// subtleEqual is a constant-time string compare for the admin token path.
func subtleEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
