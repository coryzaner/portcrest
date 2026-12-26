package patch

import (
	"math"
	"time"
)

const (
	vtEmpty    uint16 = 0
	vtNull     uint16 = 1
	vtI2       uint16 = 2
	vtI4       uint16 = 3
	vtR8       uint16 = 5
	vtDate     uint16 = 7
	vtBSTR     uint16 = 8
	vtDispatch uint16 = 9
	vtBool     uint16 = 11
	vtI8       uint16 = 20
	vtUI4      uint16 = 19
	vtInt      uint16 = 22
)

// variant matches the 64-bit Windows VARIANT layout used by IDispatch.
type variant struct {
	vt        uint16
	reserved1 uint16
	reserved2 uint16
	reserved3 uint16
	data      [2]uintptr
}

func (v variant) ptr() uintptr { return v.data[0] }

func (v variant) dispatchPtr() uintptr {
	if v.vt != vtDispatch {
		return 0
	}
	return v.ptr()
}

func (v variant) string() string {
	if v.vt != vtBSTR || v.ptr() == 0 {
		return ""
	}
	return decodeBSTR(v.ptr())
}

func (v variant) int() int {
	switch v.vt {
	case vtI2, vtBool:
		return int(int16(v.data[0]))
	case vtI4, vtInt, vtUI4:
		return int(int32(v.data[0]))
	case vtI8:
		return int(int64(v.data[0]))
	default:
		return 0
	}
}

func (v variant) bool() bool {
	switch v.vt {
	case vtBool:
		return int16(v.data[0]) != 0
	case vtI2:
		return int16(v.data[0]) != 0
	case vtI4, vtInt, vtUI4:
		return int32(v.data[0]) != 0
	default:
		return false
	}
}

func (v variant) date() string {
	switch v.vt {
	case vtDate:
		ole := math.Float64frombits(uint64(v.data[0]))
		when, ok := oleDateToTime(ole)
		if !ok {
			return ""
		}
		return when.UTC().Format(time.RFC3339)
	case vtBSTR:
		return v.string()
	default:
		return ""
	}
}

func oleDateToTime(ole float64) (time.Time, bool) {
	if math.IsNaN(ole) || math.IsInf(ole, 0) {
		return time.Time{}, false
	}
	epoch := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
	return epoch.Add(time.Duration(ole * float64(24*time.Hour))), true
}

func mapSeverityName(name, title string) string {
	switch name {
	case "Critical", "Important", "Moderate", "Low":
		return name
	}
	return mapSeverity(0, title)
}
