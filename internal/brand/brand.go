package brand

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// WinVersion is the Windows VERSIONINFO mapping for a YYMM.N product version.
type WinVersion struct {
	FileMajor, FileMinor, FilePatch, FileBuild             uint16
	ProductMajor, ProductMinor, ProductPatch, ProductBuild uint16
	FileVersion                                            string
	ProductVersion                                         string
}

func Load() Product {
	product := Product{ID: "usb-control", Name: "USB Control", Vendor: "", Version: "2612.13"}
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
	product.Version = DisplayVersion(product.Version)
	return product
}

// DisplayVersion returns the user-facing YYMM.N string, stripping a trailing
// semver or Win32 `.0` so `2612.13.0` and `2612.13.0.0` both show as `2612.13`.
func DisplayVersion(raw string) string {
	version := strings.TrimSpace(raw)
	parts := strings.Split(version, ".")
	if len(parts) >= 2 && isYYMM(parts[0]) {
		switch len(parts) {
		case 3:
			if parts[2] == "0" {
				return parts[0] + "." + parts[1]
			}
		case 4:
			if parts[2] == "0" && parts[3] == "0" {
				return parts[0] + "." + parts[1]
			}
		}
	}
	return version
}

// WindowsVersion maps a product version onto 4-part numeric VERSIONINFO fields.
// FileVersion is the 4-part string (`2612.13.0.0`); ProductVersion is YYMM.N (`2612.13`).
func WindowsVersion(raw string) (WinVersion, error) {
	display := DisplayVersion(raw)
	parts := strings.Split(display, ".")
	nums := [4]uint16{}
	if len(parts) < 2 || len(parts) > 4 {
		return WinVersion{}, fmt.Errorf("product version %q is not YYMM.N", raw)
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 16)
		if err != nil {
			return WinVersion{}, fmt.Errorf("product version %q is not numeric", raw)
		}
		nums[i] = uint16(n)
	}
	return WinVersion{
		FileMajor: nums[0], FileMinor: nums[1], FilePatch: nums[2], FileBuild: nums[3],
		ProductMajor: nums[0], ProductMinor: nums[1], ProductPatch: nums[2], ProductBuild: nums[3],
		FileVersion:    fmt.Sprintf("%d.%d.%d.%d", nums[0], nums[1], nums[2], nums[3]),
		ProductVersion: display,
	}, nil
}

// CompareProductVersion compares two YYMM.N product versions numerically.
// It returns -1 if left is older, 0 if they are equal, and 1 if left is newer.
func CompareProductVersion(left, right string) (int, error) {
	leftYYMM, leftBuild, err := parseYYMMN(left)
	if err != nil {
		return 0, err
	}
	rightYYMM, rightBuild, err := parseYYMMN(right)
	if err != nil {
		return 0, err
	}
	if leftYYMM != rightYYMM {
		if leftYYMM < rightYYMM {
			return -1, nil
		}
		return 1, nil
	}
	if leftBuild < rightBuild {
		return -1, nil
	}
	if leftBuild > rightBuild {
		return 1, nil
	}
	return 0, nil
}

func parseYYMMN(raw string) (int, int, error) {
	display := DisplayVersion(raw)
	parts := strings.Split(display, ".")
	if len(parts) != 2 || !isYYMM(parts[0]) {
		return 0, 0, fmt.Errorf("product version %q is not YYMM.N", raw)
	}
	build, err := strconv.Atoi(parts[1])
	if err != nil || build < 0 {
		return 0, 0, fmt.Errorf("product version %q is not YYMM.N", raw)
	}
	yymm, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, fmt.Errorf("product version %q is not YYMM.N", raw)
	}
	return yymm, build, nil
}

func isYYMM(value string) bool {
	if len(value) != 4 {
		return false
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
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
