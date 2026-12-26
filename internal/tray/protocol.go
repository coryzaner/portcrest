package tray

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"usbcontrol.dev/agent/internal/ipc"
)

const (
	ProtocolScheme = "portcrest"
	ProtocolHost   = "request-exception"
	AppUserModelID = "PortCrest.Tray"
)

// RequestPrefill is a sanitized device identity from a toast or protocol launch.
type RequestPrefill struct {
	VendorID  string
	ProductID string
	Serial    string
	Class     string
	Name      string
}

func BuildRequestURI(event ipc.TrayEvent) string {
	query := url.Values{}
	if id := hexID(event.VendorID); id != "" {
		query.Set("vendorId", id)
	}
	if id := hexID(event.ProductID); id != "" {
		query.Set("productId", id)
	}
	if serial := clipToken(event.Serial, 128); serial != "" {
		query.Set("serial", serial)
	}
	if class := clipToken(event.Class, 32); class != "" {
		query.Set("class", class)
	}
	if name := clipName(FriendlyEventName(event), 80); name != "" {
		query.Set("name", name)
	}
	return ProtocolScheme + "://" + ProtocolHost + "?" + query.Encode()
}

func ParseRequestURI(raw string) (RequestPrefill, error) {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil {
		return RequestPrefill{}, fmt.Errorf("the request link was not valid")
	}
	if !strings.EqualFold(parsed.Scheme, ProtocolScheme) || !strings.EqualFold(parsed.Host, ProtocolHost) {
		return RequestPrefill{}, fmt.Errorf("the request link was not valid")
	}
	query := parsed.Query()
	vendor := hexID(query.Get("vendorId"))
	product := hexID(query.Get("productId"))
	if vendor == "" || product == "" {
		return RequestPrefill{}, fmt.Errorf("the request link was missing a device id")
	}
	serial := clipToken(query.Get("serial"), 128)
	className := clipToken(query.Get("class"), 32)
	name := clipName(query.Get("name"), 80)
	if query.Get("serial") != "" && serial == "" {
		return RequestPrefill{}, fmt.Errorf("the request link contained an unsafe serial")
	}
	if query.Get("name") != "" && name == "" {
		return RequestPrefill{}, fmt.Errorf("the request link contained an unsafe device name")
	}
	return RequestPrefill{VendorID: vendor, ProductID: product, Serial: serial, Class: className, Name: name}, nil
}

func hexID(value string) string {
	raw := strings.ToLower(strings.TrimSpace(value))
	raw = strings.TrimPrefix(raw, "0x")
	if len(raw) == 0 || len(raw) > 4 {
		return ""
	}
	for _, r := range raw {
		if !unicode.Is(unicode.ASCII_Hex_Digit, r) {
			return ""
		}
	}
	for len(raw) < 4 {
		raw = "0" + raw
	}
	return raw
}

func clipToken(value string, max int) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > max {
		return ""
	}
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' {
			continue
		}
		return ""
	}
	return value
}

func clipName(value string, max int) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > max {
		return ""
	}
	for _, r := range value {
		if r < 32 || r == '"' || r == '\'' || r == '`' || r == '<' || r == '>' || r == '&' || r == '|' {
			return ""
		}
	}
	return value
}
