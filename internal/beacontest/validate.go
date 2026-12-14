package beacontest

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// A beacon technique embeds the listener URL and the per-test marker into shell
// command templates that are not only run at deploy time but also persisted and
// re-executed later (a crontab line, a ~/.bashrc entry, a systemd unit, a
// Windows Run value). A value carrying a shell metacharacter would change the
// command that runs — then, and every time the artifact fires. These validators
// are the primary control: a value that passes cannot contain anything a shell
// (or a URL parser) treats as special, so substituting it into any of the
// templates is safe.

var (
	// listenerRe admits only a plain http(s) URL: scheme, a host of
	// letters/digits/dots/hyphens, an optional numeric port and a path built
	// from unreserved characters. It excludes whitespace, quotes, every shell
	// metacharacter, credentials, a query and a fragment.
	listenerRe = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$`)
	// markerRe matches the random markers newMarker emits and the artifact
	// names derived from them; it is applied defensively so a value can never
	// carry a shell metacharacter or an internal id.
	markerRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

const maxListenerLen = 2000

// ValidateListener accepts only a plain http(s) callback URL that is safe to
// embed in a shell command and in a persistent artifact. It rejects anything
// carrying shell metacharacters, quotes, whitespace, credentials, a query or a
// fragment — the characters an injection would need.
func ValidateListener(listener string) error {
	l := strings.TrimSpace(listener)
	if l == "" {
		return fmt.Errorf("a listener URL is required")
	}
	if len(l) > maxListenerLen {
		return fmt.Errorf("listener URL is too long (max %d characters)", maxListenerLen)
	}
	if !listenerRe.MatchString(l) {
		return fmt.Errorf("listener must be a plain http(s) URL — scheme, host, optional port and path only; " +
			"no query, fragment, credentials, whitespace or shell metacharacters")
	}
	// Redundant given the regex, but makes the scheme/host/credential intent
	// explicit and guards against a future loosening of the pattern.
	u, err := url.Parse(l)
	if err != nil {
		return fmt.Errorf("listener is not a valid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("listener scheme must be http or https")
	}
	if u.Host == "" {
		return fmt.Errorf("listener must name a host")
	}
	if u.User != nil {
		return fmt.Errorf("listener must not carry credentials")
	}
	return nil
}

// validMarker reports whether a marker is safe to substitute into a command
// template. Markers are generated internally; this guards against any future
// path that supplies one.
func validMarker(marker string) bool { return markerRe.MatchString(marker) }
