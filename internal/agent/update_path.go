package agent

import (
	"path/filepath"
	"strings"
)

func splitPath(rel string) []string {
	rel = strings.Trim(rel, string(filepath.Separator))
	if rel == "" || rel == "." {
		return nil
	}
	return strings.Split(rel, string(filepath.Separator))
}
