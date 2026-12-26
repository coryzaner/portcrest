package agent

import (
	"bytes"
	"strings"
	"testing"
)

func TestRecoverPanicLogsStackAndKeepsGoing(t *testing.T) {
	var buf bytes.Buffer
	func() {
		defer RecoverPanic(func(format string, args ...any) {
			buf.WriteString(format)
			for _, arg := range args {
				buf.WriteByte(' ')
				buf.WriteString(stringify(arg))
			}
		}, "agent loop")
		panic("usb scan exploded")
	}()
	got := buf.String()
	if !strings.Contains(got, "usb scan exploded") {
		t.Fatalf("panic was not logged: %q", got)
	}
	if !strings.Contains(got, "goroutine") && !strings.Contains(strings.ToLower(got), "stack") {
		t.Fatalf("stack trace missing: %q", got)
	}
}

func TestLogPanicWritesStackAfterCallerAlreadyRecovered(t *testing.T) {
	var buf bytes.Buffer
	func() {
		defer func() {
			recovered := recover()
			if recovered == nil {
				t.Fatal("expected panic")
			}
			LogPanic(func(format string, args ...any) {
				buf.WriteString(format)
				for _, arg := range args {
					buf.WriteByte(' ')
					buf.WriteString(stringify(arg))
				}
			}, "windows service", recovered)
		}()
		panic("service exploded")
	}()
	got := buf.String()
	if !strings.Contains(got, "service exploded") {
		t.Fatalf("panic was not logged: %q", got)
	}
	if !strings.Contains(got, "goroutine") && !strings.Contains(strings.ToLower(got), "stack") {
		t.Fatalf("stack trace missing: %q", got)
	}
}

func stringify(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	default:
		return ""
	}
}
