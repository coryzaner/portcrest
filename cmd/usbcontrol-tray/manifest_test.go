package main

import (
	"os"
	"strings"
	"testing"
)

func TestTrayManifestStaysAsInvoker(t *testing.T) {
	raw, err := os.ReadFile("portcrest.manifest")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, `level="asInvoker"`) {
		t.Fatal("tray manifest must stay asInvoker so a signed-in user can open the endpoint window")
	}
	if !strings.Contains(text, "Microsoft.Windows.Common-Controls") {
		t.Fatal("tray manifest must request Common Controls so the branded window uses modern visual styles")
	}
}
