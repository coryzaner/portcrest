package agent

import (
	"testing"
)

func TestDecodePatchInventoryJSON(t *testing.T) {
	raw := []byte(`{"apps":[],"osUpdates":[{"kb":"KB5072033","title":"Security Update","severity":"Critical","rebootRequired":true,"publishedAt":"2026-12-26T00:00:00Z"}],"winget":[],"rebootPending":false,"collectedAt":"2026-12-26T21:00:00Z"}`)
	inventory, err := decodePatchInventory(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.OSUpdates) != 1 || inventory.OSUpdates[0].KB != "KB5072033" {
		t.Fatalf("inventory = %#v", inventory)
	}
	if inventory.OSUpdates[0].PublishedAt != "2026-12-26T00:00:00Z" {
		t.Fatalf("publishedAt = %s", inventory.OSUpdates[0].PublishedAt)
	}
}

func TestDecodePatchInventoryRejectsGarbage(t *testing.T) {
	if _, err := decodePatchInventory([]byte("not-json")); err == nil {
		t.Fatal("expected JSON error")
	}
}
