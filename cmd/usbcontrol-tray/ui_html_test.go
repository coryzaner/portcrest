package main

import (
	"os"
	"strings"
	"testing"
)

func TestTrayHTMLFitsWebView2NavigateToString(t *testing.T) {
	raw, err := os.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("tray HTML is empty")
	}
	if len(raw) >= 2<<20 {
		t.Fatalf("tray HTML is %d bytes; NavigateToString needs well under 2MB", len(raw))
	}
	html := string(raw)
	if !strings.Contains(html, `script-src 'unsafe-inline'`) {
		t.Fatal("tray HTML CSP must allow the inline UI script")
	}
	if !strings.Contains(html, "window.chrome.webview.postMessage") {
		t.Fatal("tray HTML must talk to the host with chrome.webview.postMessage")
	}
	if !strings.Contains(html, "Restart Service") || !strings.Contains(html, `op: "restart-service"`) {
		t.Fatal("tray HTML must offer Restart Service")
	}
	if !strings.Contains(html, "Restart App") || !strings.Contains(html, `op: "restart-app"`) {
		t.Fatal("tray HTML must offer Restart App")
	}
	if !strings.Contains(html, "background: var(--bg)") && !strings.Contains(html, "--bg: #0b0e14") {
		t.Fatal("tray HTML should paint the dark PortCrest background")
	}
}
