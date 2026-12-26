package usbids

import (
	"strings"
	"sync"
	"unicode"
)

type tables struct {
	vendors  map[string]string
	products map[string]string
}

var (
	loadOnce sync.Once
	loaded   tables
)

func load() tables {
	loadOnce.Do(func() {
		vendors := map[string]string{}
		products := map[string]string{}
		for _, line := range strings.Split(packed, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			split := strings.IndexByte(trimmed, ' ')
			if split <= 0 {
				continue
			}
			key := strings.ToLower(trimmed[:split])
			name := strings.TrimSpace(trimmed[split+1:])
			if name == "" {
				continue
			}
			if strings.Contains(key, ":") {
				products[key] = name
			} else {
				vendors[key] = name
			}
		}
		loaded = tables{vendors: vendors, products: products}
	})
	return loaded
}

func hexID(value string) string {
	raw := strings.TrimSpace(strings.ToLower(value))
	raw = strings.TrimPrefix(raw, "0x")
	if raw == "" || len(raw) > 4 {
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

// Lookup resolves a USB vendor ID and optional product ID from the local table.
// Unknown or malformed IDs return empty strings. Vendor fallback still works when
// the product ID is missing or unknown.
func Lookup(vendorID, productID string) (vendor, product string) {
	vendorKey := hexID(vendorID)
	if vendorKey == "" {
		return "", ""
	}
	db := load()
	vendor = db.vendors[vendorKey]
	productKey := hexID(productID)
	if productKey == "" {
		return vendor, ""
	}
	product = db.products[vendorKey+":"+productKey]
	return vendor, product
}

// IsGenericName reports Windows placeholder labels that should be replaced.
func IsGenericName(name string) bool {
	key := strings.ToLower(strings.TrimSpace(name))
	switch key {
	case "", "unknown", "usb device", "usb composite device", "usb mass storage device",
		"usb input device", "usb attached scsi (uas) mass storage device",
		"generic usb hub", "usb root hub":
		return true
	}
	return strings.HasPrefix(key, "usb ") && strings.HasSuffix(key, " device")
}

// FriendlyName returns a human-readable device name. Generic Windows labels are
// replaced with the local VID:PID mapping when one exists.
func FriendlyName(vendorID, productID, windowsName string) string {
	reported := strings.TrimSpace(windowsName)
	vendor, product := Lookup(vendorID, productID)
	mapped := strings.TrimSpace(strings.TrimSpace(vendor + " " + product))
	if mapped != "" && (reported == "" || IsGenericName(reported)) {
		return mapped
	}
	if reported != "" {
		return reported
	}
	if mapped != "" {
		return mapped
	}
	if vendor != "" {
		return vendor
	}
	return "USB device"
}
