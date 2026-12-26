package agent

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestSaveLoadStateAtomicUnderConcurrentReaders(t *testing.T) {
	dir := t.TempDir()
	initial := State{EndpointID: "ep_atomic", Token: "secret-token", AppliedPolicyVersion: 1, AppliedPolicyName: "Office"}
	if err := Save(dir, initial); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	stop := make(chan struct{})

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				state, err := Load(dir)
				if err != nil {
					errCh <- err
					return
				}
				if state.EndpointID != "ep_atomic" {
					errCh <- atomicTestError("lost enrollment during concurrent read")
					return
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for version := 2; version <= 40; version++ {
			next := initial
			next.AppliedPolicyVersion = version
			if err := Save(dir, next); err != nil {
				errCh <- err
				return
			}
		}
	}()

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}

	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.AppliedPolicyVersion != 40 || got.Token != "secret-token" {
		t.Fatalf("%#v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json.tmp")); err == nil {
		t.Fatal("temporary state file was left behind")
	}
}

type atomicTestError string

func (e atomicTestError) Error() string { return string(e) }

func TestSaveRuntimeActivityAndGuardAreAtomic(t *testing.T) {
	dir := t.TempDir()
	if err := SaveRuntime(dir, Runtime{DryRun: true, ConsoleURL: "https://console.example"}); err != nil {
		t.Fatal(err)
	}
	if LoadRuntime(dir).ConsoleURL != "https://console.example" {
		t.Fatal("runtime")
	}
	if err := saveActivity(dir, activityFile{Seen: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	if err := saveUpdateGuard(dir, updateGuard{}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"runtime.json", "activity.json", "update-guard.json"} {
		if _, err := os.Stat(filepath.Join(dir, name+".tmp")); err == nil {
			t.Fatalf("%s temporary file remained", name)
		}
	}
}
