package setupcfg

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	BeginMarker = "-----PORTCREST-SETUP-PAYLOAD-V1-----"
	EndMarker   = "-----END-PORTCREST-SETUP-PAYLOAD-----"
	MaxPayload  = 16 * 1024
)

// Payload is appended to PortCrest-Setup.exe at download time. It never includes a CA private key.
type Payload struct {
	Version   int    `json:"v"`
	Token     string `json:"token"`
	ExpiresAt string `json:"expiresAt"`
	Gateway   string `json:"gateway,omitempty"`
	Console   string `json:"console,omitempty"`
}

func Stamp(base []byte, payload Payload) ([]byte, error) {
	if payload.Version == 0 {
		payload.Version = 1
	}
	if strings.TrimSpace(payload.Token) == "" {
		return nil, fmt.Errorf("enrollment token is required")
	}
	if strings.Contains(strings.ToUpper(payload.Token), "PRIVATE KEY") {
		return nil, fmt.Errorf("refusing to embed a private key")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxPayload {
		return nil, fmt.Errorf("setup payload is too large")
	}
	var out bytes.Buffer
	out.Write(base)
	out.WriteByte('\n')
	out.WriteString(BeginMarker)
	out.WriteByte('\n')
	out.Write(raw)
	out.WriteByte('\n')
	out.WriteString(EndMarker)
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func Parse(exe []byte) (Payload, bool) {
	end := bytes.LastIndex(exe, []byte(EndMarker))
	if end < 0 {
		return Payload{}, false
	}
	begin := bytes.LastIndex(exe[:end], []byte(BeginMarker))
	if begin < 0 {
		return Payload{}, false
	}
	body := bytes.TrimSpace(exe[begin+len(BeginMarker) : end])
	if len(body) == 0 || len(body) > MaxPayload {
		return Payload{}, false
	}
	var payload Payload
	if err := json.Unmarshal(body, &payload); err != nil {
		return Payload{}, false
	}
	if payload.Version != 1 || strings.TrimSpace(payload.Token) == "" {
		return Payload{}, false
	}
	if strings.Contains(strings.ToUpper(string(body)), "PRIVATE KEY") {
		return Payload{}, false
	}
	return payload, true
}

func (p Payload) Expired(now time.Time) bool {
	if strings.TrimSpace(p.ExpiresAt) == "" {
		return false
	}
	when, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil {
		when, err = time.Parse(time.RFC3339Nano, p.ExpiresAt)
	}
	if err != nil {
		return true
	}
	return !when.After(now)
}
