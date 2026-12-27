package platform

import "testing"

func TestLocalAddressesSkipLoopback(t *testing.T) {
	for _, address := range LocalAddresses() {
		if address == "127.0.0.1" || address == "::1" {
			t.Fatalf("loopback leaked: %s", address)
		}
	}
}
