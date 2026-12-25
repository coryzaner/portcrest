package brand

import "testing"

func TestLoadReportsYYMMDisplayVersion(t *testing.T) {
	product := Load()
	if product.Version != "2612.1" {
		t.Fatalf("product version = %q, want 2612.1", product.Version)
	}
}

func TestDisplayVersionStripsTrailingSemverZero(t *testing.T) {
	if got := DisplayVersion("2612.1.0"); got != "2612.1" {
		t.Fatalf("DisplayVersion(2612.1.0) = %q", got)
	}
	if got := DisplayVersion("2612.1"); got != "2612.1" {
		t.Fatalf("DisplayVersion(2612.1) = %q", got)
	}
}

func TestWindowsVersionUsesFourPartNumericAndShortProductString(t *testing.T) {
	info, err := WindowsVersion("2612.1")
	if err != nil {
		t.Fatal(err)
	}
	if info.FileMajor != 2612 || info.FileMinor != 1 || info.FilePatch != 0 || info.FileBuild != 0 {
		t.Fatalf("file version = %#v", info)
	}
	if info.ProductMajor != 2612 || info.ProductMinor != 1 || info.ProductPatch != 0 || info.ProductBuild != 0 {
		t.Fatalf("product numeric version = %#v", info)
	}
	if info.FileVersion != "2612.1.0.0" {
		t.Fatalf("FileVersion string = %q", info.FileVersion)
	}
	if info.ProductVersion != "2612.1" {
		t.Fatalf("ProductVersion string = %q", info.ProductVersion)
	}
}
