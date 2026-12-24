package tray

import (
	"testing"
	"time"
)

func TestBackoffGrowsAndCaps(t *testing.T) {
	if NextBackoff(0) != 2*time.Second {
		t.Fatalf("start %s", NextBackoff(0))
	}
	if NextBackoff(2*time.Second) != 4*time.Second {
		t.Fatalf("grow %s", NextBackoff(2*time.Second))
	}
	if NextBackoff(20*time.Second) != 30*time.Second {
		t.Fatalf("cap %s", NextBackoff(20*time.Second))
	}
	if NextBackoff(30*time.Second) != 30*time.Second {
		t.Fatal("backoff should stay capped")
	}
}

func TestOfflineViewStaysVisibleWhileReconnecting(t *testing.T) {
	connecting := OfflineView("https://console.example", true)
	if connecting.Connected || connecting.Mode != "Connecting..." || connecting.Console != "https://console.example" {
		t.Fatalf("%#v", connecting)
	}
	offline := OfflineView("", false)
	if offline.Mode != "Service offline" || offline.Tooltip == "" {
		t.Fatalf("%#v", offline)
	}
}
