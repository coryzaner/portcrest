package main

import "testing"

func TestEnrollmentURL(t *testing.T) {
	tests := []struct{ raw, enroll, run string }{
		{"https://192.0.2.10:8444", "https://192.0.2.10:8444", "https://192.0.2.10:8443"},
		{"https://console.example/", "https://console.example", "https://console.example"},
		{"https://lab.example:8444/", "https://lab.example:8444", "https://lab.example:8443"},
	}
	for _, x := range tests {
		a, b, e := enrollmentURL(x.raw)
		if e != nil || a != x.enroll || b != x.run {
			t.Fatalf("%q: %q %q %v", x.raw, a, b, e)
		}
	}
	for _, x := range []string{"http://lab:8444", "https://", "https://u:p@lab:8444", "https://lab/api", "https://lab?a=1", "https://lab/#x"} {
		if _, _, e := enrollmentURL(x); e == nil {
			t.Fatalf("unsafe URL accepted: %s", x)
		}
	}
}
