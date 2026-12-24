package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type postureCase struct {
	Name     string         `json:"name"`
	Now      string         `json:"now"`
	Policy   Document       `json:"policy"`
	User     AccessUser     `json:"user"`
	Device   Device         `json:"device"`
	Computer AccessComputer `json:"computer"`
	Grants   []Grant        `json:"grants"`
	Want     Decision       `json:"want"`
}

func TestPostureFixtures(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "posture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []postureCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, item := range cases {
		now, err := time.Parse(time.RFC3339, item.Now)
		if err != nil {
			t.Fatal(err)
		}
		storage := DecideStorage(item.Policy, &item.User, AccessDevice{VendorID: item.Device.VendorID, ProductID: item.Device.ProductID, Serial: item.Device.Serial}, item.Computer, item.Grants, now)
		storage = ConstrainStorage(item.Policy, storage, item.Device, item.User, item.Computer.Compliance)
		got := DecisionFromStorage(item.Policy, storage)
		if got.Action != item.Want.Action || got.ReadOnly != item.Want.ReadOnly || got.Reason != item.Want.Reason {
			t.Fatalf("%s: got %+v want %+v", item.Name, got, item.Want)
		}
	}
}
