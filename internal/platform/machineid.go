package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
)

func MachineID() string {
	parts := machineIDParts()
	clean := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			clean = append(clean, part)
		}
	}
	if len(clean) == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(clean, "|")))
	return hex.EncodeToString(sum[:16])
}

func readTrimmed(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}
