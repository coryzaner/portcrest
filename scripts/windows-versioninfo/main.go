package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"usbcontrol.dev/agent/internal/brand"
)

type versionInfo struct {
	FixedFileInfo struct {
		FileVersion    versionParts `json:"FileVersion"`
		ProductVersion versionParts `json:"ProductVersion"`
	} `json:"FixedFileInfo"`
	StringFileInfo struct {
		CompanyName      string `json:"CompanyName"`
		FileDescription  string `json:"FileDescription"`
		FileVersion      string `json:"FileVersion"`
		InternalName     string `json:"InternalName"`
		LegalCopyright   string `json:"LegalCopyright"`
		OriginalFilename string `json:"OriginalFilename"`
		ProductName      string `json:"ProductName"`
		ProductVersion   string `json:"ProductVersion"`
	} `json:"StringFileInfo"`
	VarFileInfo struct {
		Translation struct {
			LangID    string `json:"LangID"`
			CharsetID string `json:"CharsetID"`
		} `json:"Translation"`
	} `json:"VarFileInfo"`
}

type versionParts struct {
	Major int `json:"Major"`
	Minor int `json:"Minor"`
	Patch int `json:"Patch"`
	Build int `json:"Build"`
}

func main() {
	out := flag.String("o", "versioninfo.json", "path to write goversioninfo JSON")
	original := flag.String("original-name", "", "OriginalFilename, for example PortCrest-Tray.exe")
	description := flag.String("description", "", "FileDescription shown in Explorer")
	internal := flag.String("internal-name", "", "InternalName")
	flag.Parse()
	if *original == "" || *description == "" {
		fmt.Fprintln(os.Stderr, "windows-versioninfo needs --original-name and --description")
		os.Exit(2)
	}
	product := brand.Load()
	win, err := brand.WindowsVersion(product.Version)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	info := versionInfo{}
	info.FixedFileInfo.FileVersion = versionParts{int(win.FileMajor), int(win.FileMinor), int(win.FilePatch), int(win.FileBuild)}
	info.FixedFileInfo.ProductVersion = versionParts{int(win.ProductMajor), int(win.ProductMinor), int(win.ProductPatch), int(win.ProductBuild)}
	info.StringFileInfo.CompanyName = product.Vendor
	if info.StringFileInfo.CompanyName == "" {
		info.StringFileInfo.CompanyName = "PortCrest"
	}
	info.StringFileInfo.FileDescription = *description
	info.StringFileInfo.FileVersion = win.FileVersion
	info.StringFileInfo.InternalName = *internal
	if info.StringFileInfo.InternalName == "" {
		info.StringFileInfo.InternalName = stringsTrimExe(*original)
	}
	info.StringFileInfo.LegalCopyright = "Copyright 2026 PortCrest contributors. Apache-2.0."
	info.StringFileInfo.OriginalFilename = *original
	info.StringFileInfo.ProductName = "PortCrest"
	info.StringFileInfo.ProductVersion = win.ProductVersion
	info.VarFileInfo.Translation.LangID = "0409"
	info.VarFileInfo.Translation.CharsetID = "04B0"
	raw, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil && filepath.Dir(*out) != "." {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, append(raw, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func stringsTrimExe(name string) string {
	if len(name) > 4 && (name[len(name)-4:] == ".exe" || name[len(name)-4:] == ".EXE") {
		return name[:len(name)-4]
	}
	return name
}
