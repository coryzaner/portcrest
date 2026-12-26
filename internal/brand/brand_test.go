package brand

import "testing"

func TestLoadReportsYYMMDisplayVersion(t *testing.T) {
	product := Load()
	if product.Version != "2612.10" {
		t.Fatalf("product version = %q, want 2612.10", product.Version)
	}
}

func TestDisplayVersionStripsTrailingSemverZero(t *testing.T) {
	if got := DisplayVersion("2612.6.0"); got != "2612.6" {
		t.Fatalf("DisplayVersion(2612.6.0) = %q", got)
	}
	if got := DisplayVersion("2612.6"); got != "2612.6" {
		t.Fatalf("DisplayVersion(2612.6) = %q", got)
	}
}

func TestCompareProductVersionOrdersYYMMNNumerically(t *testing.T) {
	cmp, err := CompareProductVersion("2612.6", "2612.2")
	if err != nil || cmp != 1 {
		t.Fatalf("2612.6 vs 2612.2 = %d %v", cmp, err)
	}
	cmp, err = CompareProductVersion("2612.2", "2612.6")
	if err != nil || cmp != -1 {
		t.Fatalf("2612.2 vs 2612.6 = %d %v", cmp, err)
	}
	cmp, err = CompareProductVersion("2612.10", "2612.9")
	if err != nil || cmp != 1 {
		t.Fatalf("2612.10 vs 2612.9 = %d %v", cmp, err)
	}
	cmp, err = CompareProductVersion("2612.6.0", "2612.6")
	if err != nil || cmp != 0 {
		t.Fatalf("2612.6.0 vs 2612.6 = %d %v", cmp, err)
	}
}

func TestWindowsVersionUsesFourPartNumericAndShortProductString(t *testing.T) {
	info, err := WindowsVersion("2612.10")
	if err != nil {
		t.Fatal(err)
	}
	if info.FileMajor != 2612 || info.FileMinor != 10 || info.FilePatch != 0 || info.FileBuild != 0 {
		t.Fatalf("file version = %#v", info)
	}
	if info.ProductMajor != 2612 || info.ProductMinor != 10 || info.ProductPatch != 0 || info.ProductBuild != 0 {
		t.Fatalf("product numeric version = %#v", info)
	}
	if info.FileVersion != "2612.10.0.0" {
		t.Fatalf("FileVersion string = %q", info.FileVersion)
	}
	if info.ProductVersion != "2612.10" {
		t.Fatalf("ProductVersion string = %q", info.ProductVersion)
	}
}
