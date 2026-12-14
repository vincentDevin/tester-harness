package discovery

import "testing"

func FuzzParseHosts(f *testing.F) {
	f.Add("Nmap scan report for web.example (192.0.2.10)\n80/tcp open http nginx 1.25\n443/tcp open https\n")
	f.Add("Nmap scan report for 192.0.2.11\n22/tcp open ssh OpenSSH_9.0\n")
	f.Add("Nmap scan report for db.example\n5432/tcp open postgresql\n99999/tcp open bogus\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		for _, h := range parseHosts(raw) {
			for _, s := range h.services {
				if s.port < 1 || s.port > 65535 {
					t.Fatalf("parsed port %d out of range", s.port)
				}
				if s.proto != "tcp" && s.proto != "udp" {
					t.Fatalf("parsed protocol %q", s.proto)
				}
			}
		}
	})
}

func FuzzParseGRPCServiceNames(f *testing.F) {
	f.Add("40000/grpc pkg.Service/Call\n")
	f.Add("40000/tcp grpc\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		_ = parseGRPCServiceNames(raw)
	})
}
