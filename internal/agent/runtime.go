package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Runtime is non-secret local status the tray companion reads through IPC.
type Runtime struct {
	DryRun     bool   `json:"dryRun"`
	ConsoleURL string `json:"consoleUrl,omitempty"`
}

func runtimePath(dir string) string {
	return filepath.Join(dir, "runtime.json")
}

func SaveRuntime(dir string, runtime Runtime) error {
	stateMu.Lock()
	defer stateMu.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(runtime, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(runtimePath(dir), raw, 0o644)
}

func LoadRuntime(dir string) Runtime {
	stateMu.RLock()
	defer stateMu.RUnlock()
	raw, err := os.ReadFile(runtimePath(dir))
	if err != nil {
		return Runtime{DryRun: true}
	}
	var runtime Runtime
	if json.Unmarshal(raw, &runtime) != nil {
		return Runtime{DryRun: true}
	}
	return runtime
}
