package dlp

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
)

var (
	oleMagic     = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	pdfEncryptRe = regexp.MustCompile(`/Encrypt(?:\s+\d+\s+\d+\s+R|\s*<<)`)
)

func encryptedFinding(path string, raw []byte, sum string, rules []Rule) (Finding, bool) {
	rule, ok := ruleFor(rules, "encrypted-container")
	if !ok || !isEncryptedContainer(path, raw) {
		return Finding{}, false
	}
	return Finding{
		Detector: "encrypted-container",
		Rule:     ruleName(rule),
		Path:     path,
		SHA256:   sum,
		Masked:   "encrypted-container",
		Count:    1,
		Action:   actionOf(rule),
	}, true
}

func isEncryptedContainer(path string, raw []byte) bool {
	lower := strings.ToLower(path)
	ext := strings.ToLower(filepath.Ext(lower))
	if ext == ".rpmsg" || ext == ".pfile" || ext == ".ppdf" {
		return true
	}
	if (ext == ".pdf" || bytesHas(raw, "%PDF")) && encryptedPDF(raw) {
		return true
	}
	if looksOLE(raw) && officeLike(ext) && oleEncrypted(raw) {
		return true
	}
	return false
}

func encryptedPDF(raw []byte) bool {
	cleaned := stripPDFStrings(raw)
	if pdfEncryptRe.Match(cleaned) {
		return true
	}
	return false
}

func stripPDFStrings(raw []byte) []byte {
	var out bytes.Buffer
	for i := 0; i < len(raw); i++ {
		if raw[i] != '(' {
			out.WriteByte(raw[i])
			continue
		}
		out.WriteByte(' ')
		for i++; i < len(raw); i++ {
			if raw[i] == '\\' && i+1 < len(raw) {
				i++
				continue
			}
			if raw[i] == ')' {
				break
			}
		}
	}
	return out.Bytes()
}

func looksOLE(raw []byte) bool {
	return len(raw) >= len(oleMagic) && bytes.Equal(raw[:len(oleMagic)], oleMagic)
}

func oleEncrypted(raw []byte) bool {
	for _, name := range oleStreamNames(raw) {
		switch strings.ToLower(name) {
		case "encryptedpackage", "encryptioninfo", "drmencrypteddataspace", "drmencryptedtransform":
			return true
		}
	}
	return oleNamePresent(raw, "EncryptedPackage") || oleNamePresent(raw, "EncryptionInfo") || oleNamePresent(raw, "DRMEncryptedDataSpace") || oleNamePresent(raw, "DRMEncryptedTransform") ||
		bytes.Contains(raw, []byte("EncryptedPackage")) || bytes.Contains(raw, []byte("EncryptionInfo")) || bytes.Contains(raw, []byte("DRMEncryptedDataSpace")) || bytes.Contains(raw, []byte("DRMEncryptedTransform"))
}

func oleNamePresent(raw []byte, name string) bool {
	encoded := utf16.Encode([]rune(name))
	needle := make([]byte, 0, len(encoded)*2)
	for _, unit := range encoded {
		needle = append(needle, byte(unit), byte(unit>>8))
	}
	return bytes.Contains(raw, needle)
}

func oleStreamNames(raw []byte) []string {
	if len(raw) < 512 {
		return nil
	}
	shift := binary.LittleEndian.Uint16(raw[0x1E:])
	if shift != 9 && shift != 12 {
		return nil
	}
	sectorSize := 1 << shift
	dirSector := int(binary.LittleEndian.Uint32(raw[0x30:]))
	fatCount := int(binary.LittleEndian.Uint32(raw[0x2C:]))
	if fatCount <= 0 || fatCount > 109 {
		fatCount = 1
	}
	fat := make([]uint32, 0, fatCount*(sectorSize/4))
	for i := 0; i < fatCount && i < 109; i++ {
		sector := int(binary.LittleEndian.Uint32(raw[0x4C+i*4:]))
		chunk := oleSector(raw, sector, sectorSize)
		if chunk == nil {
			break
		}
		for off := 0; off+4 <= len(chunk); off += 4 {
			fat = append(fat, binary.LittleEndian.Uint32(chunk[off:]))
		}
	}
	var names []string
	seen := map[int]bool{}
	for dirSector >= 0 && dirSector < len(fat) && !seen[dirSector] {
		seen[dirSector] = true
		chunk := oleSector(raw, dirSector, sectorSize)
		if chunk == nil {
			break
		}
		for off := 0; off+128 <= len(chunk); off += 128 {
			entry := chunk[off : off+128]
			nlen := int(binary.LittleEndian.Uint16(entry[64:]))
			if nlen < 2 || nlen > 64 {
				continue
			}
			u16 := make([]uint16, 0, nlen/2)
			for i := 0; i+1 < nlen-1; i += 2 {
				u16 = append(u16, binary.LittleEndian.Uint16(entry[i:]))
			}
			name := strings.TrimRight(string(utf16.Decode(u16)), "\x00")
			if name != "" {
				names = append(names, name)
			}
		}
		next := fat[dirSector]
		if next >= 0xFFFFFFFE {
			break
		}
		dirSector = int(next)
	}
	return names
}

func oleSector(raw []byte, sector, sectorSize int) []byte {
	if sector < 0 {
		return nil
	}
	start := 512 + sector*sectorSize
	end := start + sectorSize
	if start < 512 || end > len(raw) {
		return nil
	}
	return raw[start:end]
}

func officeLike(ext string) bool {
	switch ext {
	case ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".dot", ".dotx":
		return true
	default:
		return ext == ""
	}
}
