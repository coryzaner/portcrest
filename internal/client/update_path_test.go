package client

import "testing"

func TestUpdateDownloadLimitIsBounded(t *testing.T) {
	if UpdateDownloadLimit < 8<<20 || UpdateDownloadLimit > 128<<20 {
		t.Fatalf("update download cap %d", UpdateDownloadLimit)
	}
}
