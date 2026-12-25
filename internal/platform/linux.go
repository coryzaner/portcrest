//go:build linux

package platform

import (
	"context"
	"os/exec"

	"golang.org/x/sys/unix"
	"usbcontrol.dev/agent/internal/policy"
)

type commandRunner struct{}

func (commandRunner) Run(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

type linuxEnforcer struct {
	sysfs string
	opts  Options
}

func New(sysfs string, opts Options) (Enforcer, error) {
	if sysfs == "" {
		sysfs = "/sys/bus/usb/devices"
	}
	if opts.Runner == nil {
		opts.Runner = commandRunner{}
	}
	return &linuxEnforcer{sysfs: sysfs, opts: opts}, nil
}

func (e *linuxEnforcer) SetAccess(subjects []policy.AccessUser, endpointID, hostname, keyboard, compliance string, scan policy.ScanSettings) {
	e.opts.Subjects = subjects
	e.opts.EndpointID = endpointID
	e.opts.Hostname = hostname
	e.opts.Confirmed = keyboard
	e.opts.Compliance = compliance
	e.opts.Scanner = NewLiveScanner(scan)
}

func (e *linuxEnforcer) SetEndpointGroups(ids []string) {
	e.opts.EndpointGroups = append([]string{}, ids...)
}

func (e *linuxEnforcer) Scan() ([]Observed, error) {
	devices, err := ScanSysfs(e.sysfs)
	if err != nil {
		return nil, err
	}
	for i := range devices {
		if e.opts.Confirmed != "" && devices[i].Instance == e.opts.Confirmed && devices[i].Class == "keyboard" {
			devices[i].Baseline = true
		}
	}
	return devices, nil
}

func (e *linuxEnforcer) Apply(doc policy.Document, grants []policy.Grant, devices []Observed) error {
	if e.opts.DryRun {
		return nil
	}
	return ApplyObserved(doc, grants, devices, e.opts, now())
}

func (e *linuxEnforcer) Watch(ctx context.Context, wake chan<- struct{}) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}); err != nil {
		_ = unix.Close(fd)
		return err
	}
	go func() {
		defer unix.Close(fd)
		buf := make([]byte, 2048)
		for {
			_, err := unix.Read(fd, buf)
			if err != nil {
				return
			}
			select {
			case wake <- struct{}{}:
			default:
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
		}
	}()
	return nil
}
