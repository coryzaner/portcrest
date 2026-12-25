package brand

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Set with -X at link time when the product is renamed without editing source.
var (
	nameOverride    string
	vendorOverride  string
	versionOverride string
	idOverride      string
)

type Product struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Vendor  string `json:"vendor"`
	Version string `json:"version"`
}

func Load() Product {
	product := Product{ID: "usb-control", Name: "USB Control", Vendor: "", Version: "2612.3"}
	if raw, err := os.ReadFile(find("config/product.json")); err == nil {
		_ = json.Unmarshal(raw, &product)
	}
	if idOverride != "" {
		product.ID = idOverride
	}
	if nameOverride != "" {
		product.Name = nameOverride
	}
	if vendorOverride != "" {
		product.Vendor = vendorOverride
	}
	if versionOverride != "" {
		product.Version = versionOverride
	}
	return product
}

func find(rel string) string {
	dir, err := os.Getwd()
	if err == nil {
		for i := 0; i < 6; i++ {
			candidate := filepath.Join(dir, rel)
			if _, statErr := os.Stat(candidate); statErr == nil {
				return candidate
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return rel
	}
	return filepath.Join(filepath.Dir(exe), rel)
}
