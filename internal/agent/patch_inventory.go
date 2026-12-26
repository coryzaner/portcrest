package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"usbcontrol.dev/agent/internal/patch"
)

const patchInventoryTimeout = 75 * time.Second

func collectPatchInventory(ctx context.Context) patch.Inventory {
	if runtime.GOOS != "windows" {
		return patch.Collect(ctx)
	}
	inventory, err := collectPatchInventoryChild(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "patch inventory: %s\n", err.Error())
		return patch.Inventory{CollectedAt: time.Now().UTC().Format(time.RFC3339)}
	}
	return inventory
}

func collectPatchInventoryChild(ctx context.Context) (patch.Inventory, error) {
	exe, err := os.Executable()
	if err != nil {
		return patch.Inventory{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	childCtx, cancel := context.WithTimeout(ctx, patchInventoryTimeout)
	defer cancel()
	cmd := exec.CommandContext(childCtx, exe, "patch-inventory")
	hidePatchInventoryWindow(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		detail := bytes.TrimSpace(stderr.Bytes())
		if len(detail) == 0 {
			return patch.Inventory{}, fmt.Errorf("child process failed: %w", err)
		}
		return patch.Inventory{}, fmt.Errorf("child process failed: %w: %s", err, detail)
	}
	return decodePatchInventory(out)
}

func decodePatchInventory(raw []byte) (patch.Inventory, error) {
	var inventory patch.Inventory
	if err := json.Unmarshal(bytes.TrimSpace(raw), &inventory); err != nil {
		return patch.Inventory{}, fmt.Errorf("child inventory JSON: %w", err)
	}
	return inventory, nil
}
