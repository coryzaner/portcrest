//go:build !windows

package dlp

func authenticodeFinding(path string) (Finding, bool) {
	return Finding{}, false
}
