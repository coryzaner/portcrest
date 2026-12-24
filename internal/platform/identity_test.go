package platform

import (
	"testing"

	"usbcontrol.dev/agent/internal/policy"
)

func TestIdentityParsers(t *testing.T) {
	upn, sid, objectID := ParseSSSD("User principal name: finance@example.com\nObject SID: S-1-5-21-1101\nentryUUID: aaaa-bbbb\n")
	if upn != "finance@example.com" || sid != "S-1-5-21-1101" || objectID != "aaaa-bbbb" {
		t.Fatalf("%s %s %s", upn, sid, objectID)
	}
	mapUPN, mapSID := ParseIdentityMap("# comment\nfinance finance@example.com S-1-5-21-1101\n", "Finance")
	if mapUPN != "finance@example.com" || mapSID != "S-1-5-21-1101" {
		t.Fatalf("%s %s", mapUPN, mapSID)
	}
	user := EnrichIdentity(policy.AccessUser{Name: "finance", UPN: "finance"}, "", "finance finance@example.com S-1-5-21-1101\n")
	if user.UPN != "finance@example.com" || user.SID != "S-1-5-21-1101" || user.Logon != "finance" {
		t.Fatalf("%#v", user)
	}
	guid := []byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	var words [4]uint32
	for i := 0; i < 4; i++ {
		words[i] = uint32(guid[i*4]) | uint32(guid[i*4+1])<<8 | uint32(guid[i*4+2])<<16 | uint32(guid[i*4+3])<<24
	}
	entra := "S-1-12-1-" + itoa(words[0]) + "-" + itoa(words[1]) + "-" + itoa(words[2]) + "-" + itoa(words[3])
	if got := policy.ObjectIDFromEntraSID(entra); got != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Fatalf("%s -> %s", entra, got)
	}
	if policy.ObjectIDFromEntraSID("S-1-5-18") != "" || !safeAccount("finance") || safeAccount("-finance") || safeAccount("bad name") {
		t.Fatal("identity guards")
	}
}

func itoa(value uint32) string {
	return fmtUint(uint64(value))
}

func fmtUint(value uint64) string {
	if value == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	return string(buf[i:])
}
