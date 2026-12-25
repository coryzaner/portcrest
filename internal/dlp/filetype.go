package dlp

import (
	"bytes"
	"path/filepath"
	"strings"
)

func MagicMismatch(path string, header []byte) (string, bool) {
	ext := strings.ToLower(filepath.Ext(path))
	kind := sniff(header)
	if kind == "" || ext == "" {
		return "", false
	}
	allowed := map[string][]string{
		".txt":  {"text"},
		".jpg":  {"jpeg"},
		".jpeg": {"jpeg"},
		".png":  {"png"},
		".pdf":  {"pdf"},
		".zip":  {"zip"},
		".docx": {"zip"},
		".xlsx": {"zip"},
		".exe":  {"pe"},
		".dll":  {"pe"},
		".js":   {"text"},
	}
	want, ok := allowed[ext]
	if !ok {
		return kind, false
	}
	for _, item := range want {
		if item == kind {
			return kind, false
		}
	}
	if kind == "pe" || kind == "zip" || kind == "pdf" {
		return kind, true
	}
	return kind, false
}

func sniff(header []byte) string {
	switch {
	case len(header) >= 2 && header[0] == 'M' && header[1] == 'Z':
		return "pe"
	case len(header) >= 4 && bytes.Equal(header[:4], []byte{0x50, 0x4b, 0x03, 0x04}):
		return "zip"
	case len(header) >= 4 && bytes.Equal(header[:4], []byte("%PDF")):
		return "pdf"
	case len(header) >= 3 && header[0] == 0xff && header[1] == 0xd8 && header[2] == 0xff:
		return "jpeg"
	case len(header) >= 8 && bytes.Equal(header[:8], []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}):
		return "png"
	default:
		return "text"
	}
}
