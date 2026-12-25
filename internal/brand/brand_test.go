package brand

import "testing"

func TestLoadReportsYYMMDisplayVersion(t *testing.T) {
	product := Load()
	if product.Version != "2612.3" {
		t.Fatalf("product version = %q, want 2612.3", product.Version)
	}
}

func TestDisplayVersionStripsTrailingSemverZero(t *testing.T) {
	if got := DisplayVersion("2612.3.0"); got != "2612.3" {
		t.Fatalf("DisplayVersion(2612.3.0) = %q", got)
	}
	if got := DisplayVersion("2612.3"); got != "2612.3" {
		t.Fatalf("DisplayVersion(2612.3) = %q", got)
	}
}

func TestWindowsVersionUsesFourPartNumericAndShortProductString(t *testing.T) {
	info, err := WindowsVersion("2612.3")
	if err != nil {
		t.Fatal(err)
	}
	if info.FileMajor != 2612 || info.FileMinor != 3 || info.FilePatch != 0 || info.FileBuild != 0 {
		t.Fatalf("file version = %#v", info)
	}
	if info.ProductMajor != 2612 || info.ProductMinor != 3 || info.ProductPatch != 0 || info.ProductBuild != 0 {
		t.Fatalf("product numeric version = %#v", info)
	}
	if info.FileVersion != "2612.3.0.0" {
		t.Fatalf("FileVersion string = %q", info.FileVersion)
	}
	if info.ProductVersion != "2612.3" {
		t.Fatalf("ProductVersion string = %q", info.ProductVersion)
	}
}
