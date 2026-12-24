//go:build !windows

package main

func runService(args []string) error {
	return runAgent(args)
}
