//go:build windows

package patch

import "testing"

func TestVariantStringReadsAllocatedBSTR(t *testing.T) {
	value := variantBSTR("KB5072033")
	defer sysFree(value.ptr())
	if got := value.string(); got != "KB5072033" {
		t.Fatalf("BSTR string() = %q", got)
	}
	dateBits := variant{vt: vtDate, data: [2]uintptr{0x40e6a5c000000000, 0}}
	if got := dateBits.string(); got != "" {
		t.Fatalf("VT_DATE must not be decoded as BSTR, got %q", got)
	}
}
