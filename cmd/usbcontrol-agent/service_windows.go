//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows/svc"
	"usbcontrol.dev/agent/internal/agent"
)

func runServiceAgent(ctx context.Context, args []string) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			agent.LogPanic(logAgent, "windows service", recovered)
			err = fmt.Errorf("panic in windows service: %v", recovered)
		}
	}()
	return runAgentContext(ctx, args)
}

func runService(args []string) error {
	interactive, err := svc.IsAnInteractiveSession()
	if err != nil {
		return err
	}
	if interactive {
		return runAgent(args)
	}
	redirectServiceStderr(dataDirFromArgs(args))
	return svc.Run("usbcontrol-agent", &agentService{args: args})
}

type agentService struct{ args []string }

func (m *agentService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		for ctx.Err() == nil {
			err := runServiceAgent(ctx, m.args)
			if ctx.Err() != nil {
				done <- nil
				return
			}
			if err != nil {
				logAgent("agent loop restarted after error: %s", err.Error())
			} else {
				logAgent("agent loop restarted after unexpected exit")
			}
			time.Sleep(2 * time.Second)
		}
		done <- nil
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			status <- svc.Status{State: svc.StopPending}
			if err != nil {
				fmt.Fprintln(os.Stderr, err.Error())
				return false, 1
			}
			return false, 0
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop:
				if !agent.StopAuthorized(dataDirFromArgs(m.args)) {
					status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
					continue
				}
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			case svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}
