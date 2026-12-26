package logfile

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxBytes = 5 << 20
	DefaultKeep     = 3
)

var (
	secretPattern     = regexp.MustCompile(`(?i)(token|secret|password|passwd|pin|unlock[_-]?key|signing[_-]?key|private[_-]?key|authorization)\s*[:=]\s*\S+`)
	jsonSecretPattern = regexp.MustCompile(`(?i)"(token|secret|password|passwd|pin|unlock[_-]?key|unlockKey|signing[_-]?key|private[_-]?key|authorization|keyPem|certPem)"\s*:\s*"[^"]*"`)
	pemBlockPattern   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// Logger writes timestamped lines to a size-rotated file. Secrets are redacted.
type Logger struct {
	path     string
	maxBytes int64
	keep     int
	mu       sync.Mutex
	file     *os.File
	size     int64
}

func Open(path string, maxBytes int64, keep int) (*Logger, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("log path is required")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if keep <= 0 {
		keep = DefaultKeep
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	logger := &Logger{path: path, maxBytes: maxBytes, keep: keep}
	if err := logger.openLocked(); err != nil {
		return nil, err
	}
	return logger, nil
}

func (l *Logger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

func (l *Logger) Printf(format string, args ...any) {
	l.Write(fmt.Sprintf(format, args...))
}

func (l *Logger) Write(message string) {
	if l == nil {
		return
	}
	line := time.Now().UTC().Format(time.RFC3339) + " " + Redact(strings.TrimRight(message, "\r\n")) + "\n"
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		if err := l.openLocked(); err != nil {
			return
		}
	}
	if l.size+int64(len(line)) > l.maxBytes {
		_ = l.rotateLocked()
	}
	n, err := l.file.WriteString(line)
	if err == nil {
		l.size += int64(n)
	}
}

func Redact(message string) string {
	message = pemBlockPattern.ReplaceAllString(message, "[redacted-pem]")
	message = jsonSecretPattern.ReplaceAllString(message, `"${1}":"[redacted]"`)
	return secretPattern.ReplaceAllString(message, "${1}=[redacted]")
}

func (l *Logger) openLocked() error {
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	l.file = file
	l.size = info.Size()
	return nil
}

func (l *Logger) rotateLocked() error {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	for i := l.keep; i >= 1; i-- {
		src := l.path
		if i > 1 {
			src = fmt.Sprintf("%s.%d", l.path, i-1)
		}
		dst := fmt.Sprintf("%s.%d", l.path, i)
		_ = os.Remove(dst)
		_ = os.Rename(src, dst)
	}
	return l.openLocked()
}

func AgentStderrPath(dataDir string) string {
	if override := strings.TrimSpace(os.Getenv("PORTCREST_AGENT_STDERR")); override != "" {
		return override
	}
	if strings.TrimSpace(dataDir) != "" {
		return filepath.Join(dataDir, "logs", "agent-stderr.log")
	}
	if programData := strings.TrimSpace(os.Getenv("ProgramData")); programData != "" {
		return filepath.Join(programData, "USB Control", "logs", "agent-stderr.log")
	}
	return filepath.Join("data", "agent", "logs", "agent-stderr.log")
}

func RotateIfLarger(path string, maxBytes int64, keep int) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("log path is required")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if keep <= 0 {
		keep = DefaultKeep
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Size() <= maxBytes {
		return nil
	}
	for i := keep; i >= 1; i-- {
		src := path
		if i > 1 {
			src = fmt.Sprintf("%s.%d", path, i-1)
		}
		dst := fmt.Sprintf("%s.%d", path, i)
		_ = os.Remove(dst)
		_ = os.Rename(src, dst)
	}
	return nil
}

func AgentLogPath() string {
	if override := strings.TrimSpace(os.Getenv("PORTCREST_AGENT_LOG")); override != "" {
		return override
	}
	if programData := strings.TrimSpace(os.Getenv("ProgramData")); programData != "" {
		return filepath.Join(programData, "USB Control", "logs", "agent.log")
	}
	return filepath.Join("data", "agent", "logs", "agent.log")
}

func TrayLogPath() string {
	if override := strings.TrimSpace(os.Getenv("PORTCREST_TRAY_LOG")); override != "" {
		return override
	}
	if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
		return filepath.Join(local, "PortCrest", "logs", "tray.log")
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		home = "."
	}
	return filepath.Join(home, ".portcrest", "logs", "tray.log")
}
