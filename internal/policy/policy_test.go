package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type decisionCase struct {
	Name   string   `json:"name"`
	Policy Document `json:"policy"`
	Device Device   `json:"device"`
	Want   Decision `json:"want"`
}

func TestSharedDecisions(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "decisions.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []decisionCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 10 {
		t.Fatalf("expected shared cases, got %d", len(cases))
	}
	for _, item := range cases {
		got := Evaluate(item.Policy, item.Device)
		got.RuleName = ""
		item.Want.RuleName = ""
		if got != item.Want {
			t.Fatalf("%s: got %+v want %+v", item.Name, got, item.Want)
		}
	}
}

func TestGrantKeepsNoExec(t *testing.T) {
	doc := Document{USB: USB{DefaultAction: "block"}, Removable: Removable{BlockExecution: true, ReadOnly: true}}
	device := Device{VendorID: "0b0d", ProductID: "5501", Serial: "TEMP", Class: "storage"}
	decision := Evaluate(doc, device)
	if decision.Action != Block || !decision.NoExec {
		t.Fatalf("blocked storage should keep programs blocked: %+v", decision)
	}
	future := time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
	lifted := ApplyGrant(decision, []Grant{{ID: "gr1", VendorID: "0b0d", ProductID: "5501", Serial: "TEMP", Class: "storage", ExpiresAt: future}}, device, time.Now())
	if lifted.Action != Allow || lifted.ReadOnly || !lifted.NoExec || lifted.Reason != "temporary access" {
		t.Fatalf("grant: %+v", lifted)
	}
}
