package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const signatureMaxBytes = 256 << 20

var renamePath = os.Rename

// execCommand is the process runner used for freshclam. Tests replace it.
var execCommand = run

var activeSignatureDir string

type LocalSignature struct {
	Engine      string `json:"engine"`
	Version     string `json:"version"`
	SHA256      string `json:"sha256"`
	PublishedAt string `json:"publishedAt"`
	ImportedAt  string `json:"importedAt"`
	Source      string `json:"source"`
	Filename    string `json:"filename"`
	SizeBytes   int64  `json:"sizeBytes"`
}

type Advertised struct {
	ID          string
	Engine      string
	Version     string
	SHA256      string
	PublishedAt string
	SizeBytes   int64
	Path        string
}

func SetActiveSignatureDir(dir string) {
	activeSignatureDir = dir
}

func ResolveSignatureDir(stateDir string) string {
	if dir := strings.TrimSpace(os.Getenv("USBC_SIGNATURE_DIR")); dir != "" {
		return dir
	}
	if stateDir != "" {
		return filepath.Join(stateDir, "signatures")
	}
	return filepath.Join("data", "agent", "signatures")
}

func SignatureDirectory() string {
	if dir := strings.TrimSpace(os.Getenv("USBC_SIGNATURE_DIR")); dir != "" {
		return dir
	}
	if activeSignatureDir != "" {
		return activeSignatureDir
	}
	return ResolveSignatureDir("")
}

// MayUpdateFromInternet is false in OT mode, when signature updates are disabled,
// or when a server-hosted or imported bundle is already configured.
func MayUpdateFromInternet() bool {
	if truthy(os.Getenv("USBC_OT_MODE")) || os.Getenv("USBC_SIGNATURE_UPDATE") == "0" || os.Getenv("USBC_SIGNATURE_SOURCE") == "server" {
		return false
	}
	for _, engine := range []string{"clamav", "yara"} {
		if _, err := os.Stat(filepath.Join(engineHome(SignatureDirectory(), engine), metaName(engine))); err == nil {
			return false
		}
	}
	return true
}

func truthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func metaName(engine string) string {
	return "usbc-signature-" + engine + ".json"
}

func engineHome(dir, engine string) string {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "yara":
		return filepath.Join(dir, "yara")
	default:
		return filepath.Join(dir, "clamav")
	}
}

func SafeDownloadPath(path string) error {
	if strings.Contains(path, "..") || strings.Contains(path, "\\") || strings.Contains(path, "://") || strings.ContainsAny(path, "?\n\r") {
		return fmt.Errorf("signature download path was rejected")
	}
	if path == "/api/v1/agent/signatures/active" || path == "/gateway/v1/signatures/active" {
		return nil
	}
	const prefix = "/api/v1/agent/signatures/"
	if !strings.HasPrefix(path, prefix) {
		return fmt.Errorf("signature download path was rejected")
	}
	id := strings.TrimPrefix(path, prefix)
	if id == "" || id == "." || id == ".." {
		return fmt.Errorf("signature download path was rejected")
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return fmt.Errorf("signature download path was rejected")
		}
	}
	return nil
}

func SyncAdvertised(dir string, ad Advertised, fetch func(string) ([]byte, error)) (LocalSignature, error) {
	if err := SafeDownloadPath(ad.Path); err != nil {
		return LocalSignature{}, err
	}
	if !hashOK(ad.SHA256) {
		return LocalSignature{}, fmt.Errorf("signature checksum was rejected")
	}
	home := engineHome(dir, ad.Engine)
	current, _ := ReadLocal(home)
	if !needsSync(home, current, ad) {
		return current, nil
	}
	blob, err := fetch(ad.Path)
	if err != nil {
		return current, err
	}
	if int64(len(blob)) > signatureMaxBytes || (ad.SizeBytes > 0 && int64(len(blob)) != ad.SizeBytes) {
		return current, fmt.Errorf("signature bundle size was rejected")
	}
	if !strings.EqualFold(sumHex(blob), ad.SHA256) {
		return current, fmt.Errorf("signature checksum does not match")
	}
	name := storageName(ad.Engine, ad.Version, current.Filename)
	next := LocalSignature{
		Engine: ad.Engine, Version: ad.Version, SHA256: strings.ToLower(ad.SHA256), PublishedAt: ad.PublishedAt,
		ImportedAt: time.Now().UTC().Format(time.RFC3339), Source: "server", Filename: name, SizeBytes: int64(len(blob)),
	}
	if err := installBundle(home, next, blob); err != nil {
		return current, err
	}
	return next, nil
}

func ImportBundle(dir, file, expected string) (LocalSignature, error) {
	name, err := cleanBundleName(filepath.Base(file))
	if err != nil {
		return LocalSignature{}, err
	}
	if !allowedBundle(name) {
		return LocalSignature{}, fmt.Errorf("that file is not a signature bundle")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return LocalSignature{}, err
	}
	if len(raw) == 0 || len(raw) > signatureMaxBytes {
		return LocalSignature{}, fmt.Errorf("signature bundle size was rejected")
	}
	sum := sumHex(raw)
	if expected != "" && !strings.EqualFold(expected, sum) {
		return LocalSignature{}, fmt.Errorf("signature checksum does not match")
	}
	engine := "clamav"
	if strings.HasSuffix(strings.ToLower(name), ".yar") || strings.HasSuffix(strings.ToLower(name), ".yara") {
		engine = "yara"
	}
	now := time.Now().UTC().Format(time.RFC3339)
	next := LocalSignature{
		Engine: engine, Version: strings.TrimSuffix(strings.TrimSuffix(name, ".tar.gz"), filepath.Ext(name)), SHA256: sum,
		PublishedAt: now, ImportedAt: now, Source: "cli", Filename: name, SizeBytes: int64(len(raw)),
	}
	if err := installBundle(engineHome(dir, engine), next, raw); err != nil {
		return LocalSignature{}, err
	}
	return next, nil
}

func ReadLocal(dir string) (LocalSignature, error) {
	engine := filepath.Base(dir)
	name := metaName(engine)
	if engine != "clamav" && engine != "yara" {
		name = metaName("clamav")
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return LocalSignature{}, err
	}
	var meta LocalSignature
	if err := json.Unmarshal(raw, &meta); err != nil {
		return LocalSignature{}, err
	}
	return meta, nil
}

// VerifiedLocal checks the bundle bytes against the stored checksum.
func VerifiedLocal(dir string) (LocalSignature, bool) {
	if meta, ok := verifiedHome(engineHome(dir, "clamav")); ok {
		return meta, true
	}
	if meta, ok := verifiedHome(engineHome(dir, "yara")); ok {
		return meta, true
	}
	return verifiedHome(dir)
}

func VerifiedEngine(dir, engine string) (LocalSignature, bool) {
	return verifiedHome(engineHome(dir, engine))
}

func verifiedHome(dir string) (LocalSignature, bool) {
	meta, err := ReadLocal(dir)
	if err != nil || !hashOK(meta.SHA256) {
		return meta, false
	}
	name, err := cleanBundleName(meta.Filename)
	if err != nil {
		return meta, false
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || !strings.EqualFold(sumHex(raw), meta.SHA256) {
		return meta, false
	}
	meta.Filename = name
	return meta, true
}

// ApplyLocalFreshness overrides a probe with the managed bundle. A missing, corrupt,
// or checksum-mismatched bundle is not fresh.
func ApplyLocalFreshness(probe Probe, dir string, now time.Time) Probe {
	engine := "clamav"
	if probe.Name == "yara" || strings.Contains(probe.Name, "yara") {
		engine = "yara"
	}
	home := engineHome(dir, engine)
	meta, ok := verifiedHome(home)
	if _, err := os.Stat(filepath.Join(home, metaName(engine))); err != nil && !ok {
		return probe
	}
	probe.SignatureVersion = meta.Version
	if !ok {
		probe.SignatureKnown = false
		probe.SignatureAge = 0
		return probe
	}
	when, err := time.Parse(time.RFC3339, meta.PublishedAt)
	if err != nil {
		probe.SignatureKnown = false
		return probe
	}
	probe.SignatureKnown = true
	probe.SignatureAge = now.Sub(when)
	if probe.SignatureAge < 0 {
		probe.SignatureAge = 0
	}
	return probe
}

func refreshSignatures(now time.Time) (time.Duration, bool) {
	dir := engineHome(SignatureDirectory(), "clamav")
	if _, err := os.Stat(filepath.Join(dir, metaName("clamav"))); err == nil {
		meta, ok := verifiedHome(dir)
		if !ok {
			return 0, false
		}
		when, err := time.Parse(time.RFC3339, meta.PublishedAt)
		if err != nil {
			return 0, false
		}
		age := now.Sub(when)
		if age < 0 {
			age = 0
		}
		return age, true
	}
	paths := systemSignaturePaths()
	age, known := SignatureAge(paths, now)
	if known || !MayUpdateFromInternet() {
		return age, known
	}
	_, _ = execCommand(2*time.Minute, "freshclam", FreshclamArgs()...)
	return SignatureAge(paths, now)
}

var systemSignaturePaths = func() []string {
	return []string{
		"/var/lib/clamav/daily.cvd", "/var/lib/clamav/daily.cld",
		filepath.Join(os.Getenv("ProgramData"), "ClamAV", "db", "daily.cvd"),
	}
}

func managedDatabaseFile() (file string, managed, verified bool) {
	home := engineHome(SignatureDirectory(), "clamav")
	if strings.ContainsAny(home, "\n\r") {
		return "", false, false
	}
	if _, err := os.Stat(filepath.Join(home, metaName("clamav"))); err != nil {
		return "", false, false
	}
	meta, ok := verifiedHome(home)
	if !ok {
		return "", true, false
	}
	return filepath.Join(home, meta.Filename), true, true
}

func needsSync(home string, current LocalSignature, ad Advertised) bool {
	if !hashOK(current.SHA256) || !strings.EqualFold(current.SHA256, ad.SHA256) || publishedAfter(ad.PublishedAt, current.PublishedAt) {
		return true
	}
	_, ok := verifiedHome(home)
	return !ok
}

func publishedAfter(next, prev string) bool {
	left, errL := time.Parse(time.RFC3339, next)
	right, errR := time.Parse(time.RFC3339, prev)
	if errL != nil || errR != nil {
		return false
	}
	return left.After(right)
}

func installBundle(dir string, meta LocalSignature, blob []byte) error {
	if meta.Engine != "yara" {
		meta.Engine = "clamav"
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name, err := cleanBundleName(meta.Filename)
	if err != nil {
		return err
	}
	if err := writeAtomic(dir, name, blob); err != nil {
		return err
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return writeAtomic(dir, metaName(meta.Engine), raw)
}

func writeAtomic(dir, name string, blob []byte) error {
	clean, err := cleanBundleName(name)
	if err != nil && !strings.HasPrefix(name, "usbc-signature-") {
		return err
	}
	if strings.HasPrefix(name, "usbc-signature-") {
		clean = name
	}
	target := filepath.Join(dir, clean)
	if !inside(dir, target) {
		return fmt.Errorf("signature path was rejected")
	}
	if info, statErr := os.Lstat(target); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("signature path was rejected")
	}
	partial, err := os.CreateTemp(dir, ".partial-*")
	if err != nil {
		return err
	}
	tmp := partial.Name()
	defer os.Remove(tmp)
	if _, err := partial.Write(blob); err != nil {
		partial.Close()
		return err
	}
	if err := partial.Chmod(0o600); err != nil {
		partial.Close()
		return err
	}
	if err := partial.Close(); err != nil {
		return err
	}
	return renamePath(tmp, target)
}

func cleanBundleName(name string) (string, error) {
	base := filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	if base == "." || base == ".." || base == "" || strings.Contains(base, "..") {
		return "", fmt.Errorf("signature file name was rejected")
	}
	for _, r := range base {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-' {
			return "", fmt.Errorf("signature file name was rejected")
		}
	}
	if len(base) > 80 {
		return "", fmt.Errorf("signature file name was rejected")
	}
	return base, nil
}

func allowedForEngine(engine, name string) bool {
	lower := strings.ToLower(name)
	if engine == "yara" {
		return hasSuffix(lower, ".yar", ".yara", ".zip", ".tgz", ".tar.gz")
	}
	return hasSuffix(lower, ".cvd", ".cld", ".zip", ".tgz", ".tar.gz")
}

func hasSuffix(name string, suffixes ...string) bool {
	for _, suffix := range suffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func allowedBundle(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".cvd", ".cld", ".zip", ".tgz", ".tar.gz", ".yar", ".yara"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func storageName(engine, version, fallback string) string {
	if clean, err := cleanBundleName(fallback); err == nil && allowedForEngine(engine, clean) {
		return clean
	}
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return -1
	}, version)
	if safe == "" {
		safe = "bundle"
	}
	if engine == "yara" {
		return safe + ".yar"
	}
	return safe + ".cvd"
}

func inside(dir, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(target))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func hashOK(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func sumHex(blob []byte) string {
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:])
}
