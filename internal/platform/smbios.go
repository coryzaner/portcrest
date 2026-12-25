package platform

import "encoding/binary"

// ParseSMBIOSUUID reads the type-1 System Information UUID from a raw SMBIOS table.
func ParseSMBIOSUUID(table []byte) string {
	offset := 0
	for offset+4 <= len(table) {
		typ := table[offset]
		length := int(table[offset+1])
		if length < 4 || offset+length > len(table) {
			return ""
		}
		if typ == 1 && length >= 0x19 {
			return formatSMBIOSUUID(table[offset+8 : offset+24])
		}
		next := offset + length
		for next+1 < len(table) {
			if table[next] == 0 && table[next+1] == 0 {
				next += 2
				break
			}
			next++
		}
		if next <= offset {
			return ""
		}
		offset = next
		if typ == 127 {
			break
		}
	}
	return ""
}

func formatSMBIOSUUID(raw []byte) string {
	if len(raw) != 16 {
		return ""
	}
	zero, ones := true, true
	for _, b := range raw {
		if b != 0 {
			zero = false
		}
		if b != 0xff {
			ones = false
		}
	}
	if zero || ones {
		return ""
	}
	return sprintfUUID(
		binary.LittleEndian.Uint32(raw[0:4]),
		binary.LittleEndian.Uint16(raw[4:6]),
		binary.LittleEndian.Uint16(raw[6:8]),
		raw[8:16],
	)
}

func sprintfUUID(a uint32, b, c uint16, rest []byte) string {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 36)
	put := func(dst []byte, value uint64, digits int) {
		for i := digits - 1; i >= 0; i-- {
			dst[i] = hex[value&0xf]
			value >>= 4
		}
	}
	put(out[0:8], uint64(a), 8)
	out[8] = '-'
	put(out[9:13], uint64(b), 4)
	out[13] = '-'
	put(out[14:18], uint64(c), 4)
	out[18] = '-'
	put(out[19:23], uint64(rest[0])<<8|uint64(rest[1]), 4)
	out[23] = '-'
	for i := 0; i < 6; i++ {
		put(out[24+i*2:26+i*2], uint64(rest[2+i]), 2)
	}
	return string(out)
}
