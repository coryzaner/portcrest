package policy

import (
	"net"
	"strings"
)

func ParseCIDR(value string) (*net.IPNet, bool) {
	text := strings.TrimSpace(value)
	if text == "" || len(text) > 64 {
		return nil, false
	}
	if !strings.Contains(text, "/") {
		ip := net.ParseIP(text)
		if ip == nil {
			return nil, false
		}
		if v4 := ip.To4(); v4 != nil {
			return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, true
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, true
	}
	_, network, err := net.ParseCIDR(text)
	if err != nil {
		return nil, false
	}
	return network, true
}

func IPInCIDR(address, cidr string) bool {
	ip := net.ParseIP(strings.TrimSpace(address))
	block, ok := ParseCIDR(cidr)
	if ip == nil || !ok {
		return false
	}
	return block.Contains(ip)
}

func AnyIPInCIDRs(addresses, cidrs []string) bool {
	for _, address := range addresses {
		for _, cidr := range cidrs {
			if IPInCIDR(address, cidr) {
				return true
			}
		}
	}
	return false
}
