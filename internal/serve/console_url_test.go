package serve

import "testing"

func TestCheckConsoleURL(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"", "https://harness.example.com/app/", "http://10.0.0.5:8081/app"} {
		if err := checkConsoleURL(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"harness.example.com/app/", "ftp://harness.example.com", "https:///app/",
		"https://harness.example.com/app/?token=x", "https://harness.example.com/app/#/findings", "https://[::1"} {
		if err := checkConsoleURL(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}
