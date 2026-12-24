//go:build windows

package platform

import (
	"context"
	"os/exec"
	"time"
)

const domainGroupScript = `$id = [System.Security.Principal.WindowsIdentity]::GetCurrent(); foreach ($g in $id.Groups) { $name = ''; try { $name = $g.Translate([System.Security.Principal.NTAccount]).Value } catch {} ; Write-Output ($g.Value + '|' + $name) }`

// DomainGroups reads the machine token's domain groups. The command is fixed.
// A failure leaves the previous report in place because ok is false.
func DomainGroups() ([]string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", domainGroupScript)
	out, err := command.Output()
	if err != nil {
		return nil, false
	}
	return ParseDomainGroups(string(out)), true
}
