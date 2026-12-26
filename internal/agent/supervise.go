package agent

import (
	"context"
	"fmt"
	"runtime/debug"
	"time"

	"usbcontrol.dev/agent/internal/platform"
)

// LoopOptions controls the long-running agent cycle.
type LoopOptions struct {
	Interval   time.Duration
	Wake       <-chan struct{}
	Log        func(string, ...any)
	AfterCycle func(error)
}

// RecoverPanic logs a panic and stack trace so a worker cannot silently kill the process.
func RecoverPanic(log func(string, ...any), where string) {
	recovered := recover()
	if recovered == nil {
		return
	}
	LogPanic(log, where, recovered)
}

// LogPanic writes a recovered panic and stack trace. Call this after the
// deferred function has already consumed recover(), because recover() only
// works when invoked directly by that deferred function.
func LogPanic(log func(string, ...any), where string, recovered any) {
	if recovered == nil {
		return
	}
	stack := debug.Stack()
	if log != nil {
		log("panic in %s: %s\n%s", where, fmt.Sprint(recovered), stack)
		return
	}
	fmt.Printf("panic in %s: %s\n%s\n", where, fmt.Sprint(recovered), stack)
}

// RunLoop scans and applies policy until ctx is cancelled. Cycle errors and panics
// are logged and never stop the Windows service.
func RunLoop(ctx context.Context, dir string, enforcer platform.Enforcer, opt LoopOptions) error {
	interval := opt.Interval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	logf := opt.Log
	for {
		err := runOnceSafe(dir, enforcer, logf)
		if err != nil && logf != nil {
			logf("run failed: %s", err.Error())
		}
		if warning := LastCycleWarning(); warning != "" && logf != nil {
			logf("run warning: %s", warning)
		}
		if opt.AfterCycle != nil {
			opt.AfterCycle(err)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-opt.Wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func runOnceSafe(dir string, enforcer platform.Enforcer, logf func(string, ...any)) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("panic: %v", recovered)
			if logf != nil {
				logf("panic in agent cycle: %s\n%s", fmt.Sprint(recovered), debug.Stack())
			}
		}
	}()
	return RunOnce(dir, enforcer)
}
