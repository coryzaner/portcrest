package patch

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

var wingetID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$`)
var installArg = regexp.MustCompile(`^[A-Za-z0-9_./:=+@%-]{1,128}$`)
var storedName = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(msi|exe|msix|msixbundle)$`)

var shellNames = map[string]bool{
	"cmd": true, "cmd.exe": true, "powershell": true, "powershell.exe": true,
	"pwsh": true, "pwsh.exe": true, "bash": true, "sh": true, "wscript": true, "cscript": true,
	"msiexec": true, "msiexec.exe": true,
}

func ValidateWingetID(id string) (string, error) {
	id = strings.TrimSpace(id)
	if !wingetID.MatchString(id) {
		return "", fmt.Errorf("that winget package id was rejected")
	}
	return id, nil
}

func ValidateInstallArgv(args []string) ([]string, error) {
	if len(args) > 32 {
		return nil, fmt.Errorf("use 32 silent install arguments or fewer")
	}
	out := make([]string, 0, len(args))
	for _, item := range args {
		arg := strings.TrimSpace(item)
		if arg == "" {
			continue
		}
		lower := strings.ToLower(arg)
		if shellNames[lower] || lower == "/c" || lower == "-c" || lower == "-command" || lower == "/k" {
			return nil, fmt.Errorf("silent install arguments cannot invoke a shell")
		}
		if !installArg.MatchString(arg) || strings.ContainsAny(arg, "&|;<>$`") {
			return nil, fmt.Errorf("that install argument was rejected")
		}
		out = append(out, arg)
	}
	return out, nil
}

func ValidateStoredName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !storedName.MatchString(name) || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("that package file name was rejected")
	}
	return name, nil
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func VerifySHA256(data []byte, expected string) error {
	want := strings.ToLower(strings.TrimSpace(expected))
	if len(want) != 64 {
		return fmt.Errorf("the package hash does not match the signed job")
	}
	if SHA256Hex(data) != want {
		return fmt.Errorf("the package hash does not match the signed job")
	}
	return nil
}

func WingetUpgradeArgs(id string) ([]string, error) {
	clean, err := ValidateWingetID(id)
	if err != nil {
		return nil, err
	}
	return []string{"upgrade", "--id", clean, "--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements"}, nil
}

func PackageCommand(path, ext string, args []string) (string, []string, error) {
	clean, err := ValidateInstallArgv(args)
	if err != nil {
		return "", nil, err
	}
	switch strings.ToLower(ext) {
	case ".msi", "msi":
		return "msiexec.exe", append([]string{"/i", path, "/qn"}, clean...), nil
	case ".msix", "msix":
		return "powershell.exe", nil, fmt.Errorf("MSIX installs use Add-AppxPackage through a fixed argument list")
	default:
		return path, clean, nil
	}
}

func MsixArgs(path string) []string {
	return []string{"-NoProfile", "-NonInteractive", "-Command", "Add-AppxPackage", "-LiteralPath", path}
}
