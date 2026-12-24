package platform

import (
	"time"

	"usbcontrol.dev/agent/internal/policy"
	"usbcontrol.dev/agent/internal/scan"
)

type liveScanner struct {
	settings policy.ScanSettings
}

func NewLiveScanner(settings policy.ScanSettings) Scanner {
	return liveScanner{settings: settings}
}

func (s liveScanner) Scan(path, mode string, maxAge time.Duration) ScanResult {
	if s.settings.MaxSignatureAgeHours > 0 {
		maxAge = time.Duration(s.settings.MaxSignatureAgeHours) * time.Hour
	}
	if s.settings.ForceBeforeMount {
		mode = "open-source"
	}
	result := scan.ScanPath(path, mode, maxAge, s.settings.YaraRules, s.settings.YaraEnabled)
	return ScanResult{Result: result.Result, Detail: result.JSON()}
}
