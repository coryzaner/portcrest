package patch

import (
	"bufio"
	"bytes"
	"context"
	"os/exec"
	"strings"
	"time"
)

type InstalledApp struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	InstalledAt string `json:"installedAt"`
	ProductCode string `json:"productCode"`
	Uninstall   string `json:"uninstall"`
}

type OSUpdate struct {
	KB             string `json:"kb"`
	Title          string `json:"title"`
	Severity       string `json:"severity"`
	RebootRequired bool   `json:"rebootRequired"`
	PublishedAt    string `json:"publishedAt"`
}

type WingetUpgrade struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Available string `json:"available"`
}

type Inventory struct {
	Apps          []InstalledApp  `json:"apps"`
	OSUpdates     []OSUpdate      `json:"osUpdates"`
	Winget        []WingetUpgrade `json:"winget"`
	RebootPending bool            `json:"rebootPending"`
	CollectedAt   string          `json:"collectedAt"`
}

func Collect(ctx context.Context) Inventory {
	apps := collectApps()
	updates, reboot := collectOSUpdates()
	winget := collectWinget(ctx)
	return Inventory{
		Apps: apps, OSUpdates: updates, Winget: winget,
		RebootPending: reboot, CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

func collectWinget(ctx context.Context) []WingetUpgrade {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "winget", "upgrade", "--accept-source-agreements", "--disable-interactivity")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return ParseWingetUpgrade(out)
}

func ParseWingetUpgrade(out []byte) []WingetUpgrade {
	scanner := bufio.NewScanner(bytes.NewReader(out))
	var rows []WingetUpgrade
	seenHeader := false
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if strings.HasPrefix(strings.TrimSpace(line), "---") {
			seenHeader = true
			continue
		}
		if !seenHeader {
			continue
		}
		fields := splitWinget(line)
		if len(fields) < 4 {
			continue
		}
		id := fields[1]
		if _, err := ValidateWingetID(id); err != nil {
			continue
		}
		rows = append(rows, WingetUpgrade{Name: fields[0], ID: id, Version: fields[2], Available: fields[3]})
	}
	return rows
}

func splitWinget(line string) []string {
	parts := strings.Fields(line)
	if len(parts) < 4 {
		return nil
	}
	// Name may contain spaces; ID is the first token that looks like a package id after the name.
	idIndex := -1
	for i := 1; i < len(parts)-2; i++ {
		if _, err := ValidateWingetID(parts[i]); err == nil && strings.Contains(parts[i], ".") {
			idIndex = i
			break
		}
	}
	if idIndex < 1 {
		return nil
	}
	name := strings.Join(parts[:idIndex], " ")
	id := parts[idIndex]
	version := parts[idIndex+1]
	available := parts[idIndex+2]
	return []string{name, id, version, available}
}

func ParseUninstallRecord(name, version, publisher, installed, product, uninstall, quiet string) InstalledApp {
	code := strings.TrimSpace(product)
	if code == "" {
		code = productCodeFrom(uninstall)
	}
	quietUninstall := strings.TrimSpace(quiet)
	if quietUninstall == "" {
		quietUninstall = strings.TrimSpace(uninstall)
	}
	return InstalledApp{
		Name: strings.TrimSpace(name), Version: strings.TrimSpace(version), Publisher: strings.TrimSpace(publisher),
		InstalledAt: strings.TrimSpace(installed), ProductCode: code, Uninstall: quietUninstall,
	}
}

func productCodeFrom(uninstall string) string {
	start := strings.Index(uninstall, "{")
	end := strings.Index(uninstall, "}")
	if start >= 0 && end > start {
		return uninstall[start : end+1]
	}
	return ""
}
