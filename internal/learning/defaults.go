package learning

import "encoding/json"

// DefaultSurfaces is the compiled baseline of every tunable surface, written
// as methodology version 1 on first boot. Only discovery profiles carry a
// concrete step list today; the other surfaces start empty because their
// consumers still read compiled defaults, and a lesson can add the first row
// without pretending an override exists.
func DefaultSurfaces() map[string]json.RawMessage {
	return map[string]json.RawMessage{
		SurfaceDiscoveryProfiles:  json.RawMessage(`{"quick":["nmap-advanced","nmap"],"full":["nmap-advanced","nmap","dns_lookup","whois"],"web":["nmap","katana"]}`),
		SurfaceToolHeuristics:     json.RawMessage(`{}`),
		SurfaceCatalogueProfile:   json.RawMessage(`{"weights":{}}`),
		SurfaceRetestTemplates:    json.RawMessage(`{}`),
		SurfaceDetectionTemplates: json.RawMessage(`{}`),
	}
}
