//go:build windows

package patch

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

func collectApps() []InstalledApp {
	var apps []InstalledApp
	seen := map[string]bool{}
	paths := []struct {
		root registry.Key
		path string
		flag uint32
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.WOW64_64KEY},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, registry.WOW64_32KEY},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, 0},
	}
	for _, item := range paths {
		apps = append(apps, readUninstall(item.root, item.path, item.flag, seen)...)
	}
	for _, sid := range userSIDs() {
		apps = append(apps, readUninstall(registry.USERS, sid+`\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, 0, seen)...)
	}
	return apps
}

func userSIDs() []string {
	key, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer key.Close()
	names, err := key.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	var out []string
	for _, name := range names {
		if strings.HasPrefix(name, "S-1-5-21-") && !strings.HasSuffix(name, "_Classes") {
			out = append(out, name)
		}
	}
	return out
}

func readUninstall(root registry.Key, path string, flag uint32, seen map[string]bool) []InstalledApp {
	key, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|flag)
	if err != nil {
		return nil
	}
	defer key.Close()
	names, err := key.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	var apps []InstalledApp
	for _, name := range names {
		sub, err := registry.OpenKey(key, name, registry.QUERY_VALUE|flag)
		if err != nil {
			continue
		}
		display, _, _ := sub.GetStringValue("DisplayName")
		if strings.TrimSpace(display) == "" {
			sub.Close()
			continue
		}
		version, _, _ := sub.GetStringValue("DisplayVersion")
		publisher, _, _ := sub.GetStringValue("Publisher")
		installed, _, _ := sub.GetStringValue("InstallDate")
		uninstall, _, _ := sub.GetStringValue("UninstallString")
		quiet, _, _ := sub.GetStringValue("QuietUninstallString")
		product, _, _ := sub.GetStringValue("ProductID")
		sub.Close()
		app := ParseUninstallRecord(display, version, publisher, installed, product, uninstall, quiet)
		if app.ProductCode == "" && strings.HasPrefix(name, "{") {
			app.ProductCode = name
		}
		keyName := strings.ToLower(app.Name + "|" + app.Version + "|" + app.ProductCode)
		if seen[keyName] {
			continue
		}
		seen[keyName] = true
		apps = append(apps, app)
		if len(apps) >= 2000 {
			break
		}
	}
	return apps
}
