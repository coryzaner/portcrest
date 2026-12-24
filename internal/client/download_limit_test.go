package client

import "testing"

func TestSignatureDownloadMatchesServerCap(t *testing.T) {
	if SignatureDownloadLimit != 256<<20 {
		t.Fatalf("download cap %d", SignatureDownloadLimit)
	}
}
