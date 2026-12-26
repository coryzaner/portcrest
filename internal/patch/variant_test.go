package patch

import (
	"math"
	"testing"
	"time"
)

func TestVariantStringNeverDereferencesNonBSTR(t *testing.T) {
	dateBits := uintptr(0x40e6a5c000000000) // 2026-12-26 OLE DATE bits
	cases := []variant{
		{vt: vtEmpty, data: [2]uintptr{dateBits, 0}},
		{vt: vtNull, data: [2]uintptr{dateBits, 0}},
		{vt: vtDate, data: [2]uintptr{dateBits, 0}},
		{vt: vtI4, data: [2]uintptr{4, 0}},
		{vt: vtBool, data: [2]uintptr{0xffff, 0}},
		{vt: vtDispatch, data: [2]uintptr{dateBits, 0}},
	}
	for _, value := range cases {
		if got := value.string(); got != "" {
			t.Fatalf("vt=%d string() = %q, want empty so a non-BSTR is never treated as a pointer", value.vt, got)
		}
	}
}

func TestVariantStringReadsBSTROnly(t *testing.T) {
	empty := variant{vt: vtBSTR}
	if got := empty.string(); got != "" {
		t.Fatalf("nil BSTR = %q", got)
	}
}

func TestVariantDispatchRequiresVTDispatch(t *testing.T) {
	dateBits := uintptr(0x40e6a5c000000000)
	if got := (variant{vt: vtDate, data: [2]uintptr{dateBits, 0}}).dispatchPtr(); got != 0 {
		t.Fatal("VT_DATE must not be treated as IDispatch")
	}
	if got := (variant{vt: vtBSTR, data: [2]uintptr{dateBits, 0}}).dispatchPtr(); got != 0 {
		t.Fatal("VT_BSTR must not be treated as IDispatch")
	}
	if got := (variant{vt: vtEmpty}).dispatchPtr(); got != 0 {
		t.Fatal("VT_EMPTY must not be treated as IDispatch")
	}
	if got := (variant{vt: vtDispatch}).dispatchPtr(); got != 0 {
		t.Fatal("nil VT_DISPATCH should stay nil")
	}
	ptr := uintptr(0x1000)
	if got := (variant{vt: vtDispatch, data: [2]uintptr{ptr, 0}}).dispatchPtr(); got != ptr {
		t.Fatalf("VT_DISPATCH pointer = %#x", got)
	}
}

func TestVariantIntAndBoolRejectMismatchedTypes(t *testing.T) {
	dateBits := uintptr(0x40e6a5c000000000)
	if got := (variant{vt: vtDate, data: [2]uintptr{dateBits, 0}}).int(); got != 0 {
		t.Fatalf("VT_DATE int() = %d", got)
	}
	if got := (variant{vt: vtBSTR, data: [2]uintptr{dateBits, 0}}).int(); got != 0 {
		t.Fatalf("VT_BSTR int() = %d", got)
	}
	if got := (variant{vt: vtI4, data: [2]uintptr{uintptr(uint32(3)), 0}}).int(); got != 3 {
		t.Fatalf("VT_I4 int() = %d", got)
	}
	if !(variant{vt: vtBool, data: [2]uintptr{0xffff, 0}}).bool() {
		t.Fatal("VARIANT_TRUE should be true")
	}
	if (variant{vt: vtBool, data: [2]uintptr{0, 0}}).bool() {
		t.Fatal("VARIANT_FALSE should be false")
	}
	if (variant{vt: vtDate, data: [2]uintptr{dateBits, 0}}).bool() {
		t.Fatal("VT_DATE must not be treated as bool")
	}
}

func TestVariantDateConvertsOLEDATEtoRFC3339(t *testing.T) {
	ole := 46382.0 // 2026-12-26
	bits := math.Float64bits(ole)
	got := (variant{vt: vtDate, data: [2]uintptr{uintptr(bits), 0}}).date()
	parsed, err := time.Parse(time.RFC3339, got)
	if err != nil {
		t.Fatalf("date() = %q: %v", got, err)
	}
	want := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	if !parsed.Equal(want) {
		t.Fatalf("date() = %s, want %s", parsed.Format(time.RFC3339), want.Format(time.RFC3339))
	}
}

func TestVariantDateAcceptsBSTRAndRejectsOtherTypes(t *testing.T) {
	if got := (variant{vt: vtI4, data: [2]uintptr{7, 0}}).date(); got != "" {
		t.Fatalf("VT_I4 date() = %q", got)
	}
	if got := (variant{vt: vtEmpty}).date(); got != "" {
		t.Fatalf("VT_EMPTY date() = %q", got)
	}
	if got := (variant{vt: vtNull}).date(); got != "" {
		t.Fatalf("VT_NULL date() = %q", got)
	}
}

func TestMapSeverityReadsWUAStrings(t *testing.T) {
	if got := mapSeverityName("Critical", "2026-01 Cumulative Update"); got != "Critical" {
		t.Fatalf("severity = %s", got)
	}
	if got := mapSeverityName("Important", "Security Update"); got != "Important" {
		t.Fatalf("severity = %s", got)
	}
	if got := mapSeverity(0, "Important Security Update"); got != "Important" {
		t.Fatalf("title fallback = %s", got)
	}
}
