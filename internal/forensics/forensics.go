package forensics

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Settings struct {
	Enabled         bool  `json:"enabled"`
	ShadowCopy      bool  `json:"shadowCopy"`
	MaxFileBytes    int64 `json:"maxFileBytes"`
	RetentionFiles  int   `json:"retentionFiles"`
	RetentionBytes  int64 `json:"retentionBytes"`
}

type Record struct {
	SHA256    string `json:"sha256"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	User      string `json:"user"`
	Serial    string `json:"serial"`
	Timestamp string `json:"timestamp"`
	Copied    bool   `json:"copied"`
}

func Defaults() Settings {
	return Settings{Enabled: false, ShadowCopy: false, MaxFileBytes: 8 << 20, RetentionFiles: 200, RetentionBytes: 64 << 20}
}

func Normalize(input Settings) Settings {
	out := Defaults()
	out.Enabled = input.Enabled
	out.ShadowCopy = input.ShadowCopy
	if input.MaxFileBytes > 0 {
		out.MaxFileBytes = input.MaxFileBytes
	}
	if out.MaxFileBytes > 32<<20 {
		out.MaxFileBytes = 32 << 20
	}
	if input.RetentionFiles > 0 {
		out.RetentionFiles = input.RetentionFiles
	}
	if out.RetentionFiles > 2000 {
		out.RetentionFiles = 2000
	}
	if input.RetentionBytes > 0 {
		out.RetentionBytes = input.RetentionBytes
	}
	if out.RetentionBytes > 256<<20 {
		out.RetentionBytes = 256 << 20
	}
	return out
}

func Capture(dir, path, user, serial string, settings Settings, now time.Time) (Record, error) {
	settings = Normalize(settings)
	info, err := os.Lstat(path)
	if err != nil {
		return Record{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		return Record{}, nil
	}
	sum, size, err := hashFile(path, settings.MaxFileBytes)
	if err != nil {
		return Record{}, err
	}
	record := Record{
		SHA256: sum, Name: filepath.Base(path), Size: size, User: user, Serial: serial,
		Timestamp: now.UTC().Format(time.RFC3339),
	}
	if settings.ShadowCopy && size > 0 && size <= settings.MaxFileBytes {
		if err := storeCopy(dir, path, sum, settings); err == nil {
			record.Copied = true
		}
	}
	return record, appendLedger(dir, record, settings)
}

func hashFile(path string, capBytes int64) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, capBytes+1))
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), written, nil
}

func storeCopy(dir, path, sum string, settings Settings) error {
	root := filepath.Join(dir, "shadow")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	dest := filepath.Join(root, sum)
	if _, err := os.Stat(dest); err == nil {
		return prune(root, settings)
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, io.LimitReader(in, settings.MaxFileBytes))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dest)
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	return prune(root, settings)
}

func prune(root string, settings Settings) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	type item struct {
		path string
		mod  time.Time
		size int64
	}
	var files []item
	var total int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || entry.IsDir() {
			continue
		}
		files = append(files, item{path: filepath.Join(root, entry.Name()), mod: info.ModTime(), size: info.Size()})
		total += info.Size()
	}
	for (len(files) > settings.RetentionFiles || total > settings.RetentionBytes) && len(files) > 0 {
		oldest := 0
		for i := 1; i < len(files); i++ {
			if files[i].mod.Before(files[oldest].mod) {
				oldest = i
			}
		}
		_ = os.Remove(files[oldest].path)
		total -= files[oldest].size
		files = append(files[:oldest], files[oldest+1:]...)
	}
	return nil
}

func appendLedger(dir string, record Record, settings Settings) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "forensics.jsonl")
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(append(raw, '\n'))
	_ = file.Close()
	if err != nil {
		return err
	}
	return trimLedger(path, settings.RetentionFiles)
}

func trimLedger(path string, keep int) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) <= keep {
		return nil
	}
	return os.WriteFile(path, []byte(strings.Join(lines[len(lines)-keep:], "\n")+"\n"), 0o600)
}
