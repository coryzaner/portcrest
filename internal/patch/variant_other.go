//go:build !windows

package patch

func decodeBSTR(uintptr) string { return "" }
