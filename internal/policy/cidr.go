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
	ip := normalizeIP(address)
	block, ok := ParseCIDR(cidr)
	if ip == nil || !ok {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if v4 := block.IP.To4(); v4 != nil && ip.To4() != nil {
		block = &net.IPNet{IP: v4, Mask: ipv4Mask(block)}
	}
	return block.Contains(ip)
}

func normalizeIP(address string) net.IP {
	text := strings.TrimSpace(address)
	if host, _, err := net.SplitHostPort(text); err == nil {
		text = host
	}
	ip := net.ParseIP(text)
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

func ipv4Mask(block *net.IPNet) net.IPMask {
	if len(block.Mask) == 4 {
		return block.Mask
	}
	if len(block.Mask) == 16 {
		return net.IPMask(block.Mask[12:])
	}
	return block.Mask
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
