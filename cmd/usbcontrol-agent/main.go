package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/agent"
	"usbcontrol.dev/agent/internal/brand"
	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/logfile"
	"usbcontrol.dev/agent/internal/patch"
	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/scan"
)

var agentLog *logfile.Logger

func logAgent(format string, args ...any) {
	if agentLog != nil {
		agentLog.Printf(format, args...)
	}
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		product := brand.Load()
		fmt.Printf("%s %s\n", product.Name, product.Version)
	case "enroll":
		os.Exit(run(enroll(os.Args[2:])))
	case "run":
		os.Exit(run(runAgent(os.Args[2:])))
	case "service":
		os.Exit(run(runService(os.Args[2:])))
	case "status":
		os.Exit(run(status(os.Args[2:])))
	case "request":
		os.Exit(run(request(os.Args[2:])))
	case "unlock":
		os.Exit(run(localUnlock(os.Args[2:])))
	case "confirm-keyboard":
		os.Exit(run(confirmKeyboard(os.Args[2:])))
	case "sync", "resend-policy":
		os.Exit(run(syncPolicy(os.Args[2:])))
	case "import-signatures":
		os.Exit(run(importSignatures(os.Args[2:])))
	case "apply-update":
		os.Exit(run(applyUpdate(os.Args[2:])))
	case "patch-inventory":
		os.Exit(run(patchInventory()))
	case "authorize-stop", "uninstall":
		os.Exit(run(authorizeStop(os.Args[2:])))
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "Usage: usbcontrol-agent enroll|run|service|status|request|unlock|confirm-keyboard|sync|import-signatures|apply-update|authorize-stop|uninstall|version\n")
}

func patchInventory() error {
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	inventory := patch.Collect(ctx)
	return json.NewEncoder(os.Stdout).Encode(inventory)
}

func applyUpdate(args []string) error {
	flags := flag.NewFlagSet("apply-update", flag.ContinueOnError)
	install := flags.String("install", "", "directory that holds the installed agent and tray")
	data := flags.String("data", "", "agent state directory")
	stage := flags.String("stage", "", "directory with the verified update binaries")
	version := flags.String("version", "", "target version")
	agentSHA := flags.String("agent-sha256", "", "expected SHA-256 of the staged agent")
	traySHA := flags.String("tray-sha256", "", "expected SHA-256 of the staged tray")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *install == "" || *data == "" || *stage == "" || *agentSHA == "" || *traySHA == "" {
		return fmt.Errorf("apply-update needs --install, --data, --stage, --agent-sha256, and --tray-sha256")
	}
	return agent.ApplyPendingUpdate(*install, *data, *stage, *version, *agentSHA, *traySHA)
}

func enrollmentToken(flagValue, file string) (string, error) {
	if file == "-" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(raw)), nil
	}
	if file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return strings.TrimSpace(flagValue), nil
}

func run(err error) int {
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	return 0
}

func enroll(args []string) error {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	server := flags.String("server", "", "enroll URL, for example https://127.0.0.1:8443")
	tokenFlag := flags.String("token", "", "one-time enrollment token; prefer --token-file so the token is not on the command line")
	tokenFile := flags.String("token-file", "", "file containing the one-time enrollment token, or - to read stdin")
	ca := flags.String("ca", "", "agent CA certificate")
	system := flags.Bool("system-roots", false, "trust the system certificate store")
	data := flags.String("data", "data/agent", "state directory")
	host := flags.String("hostname", "", "computer name")
	if err := flags.Parse(args); err != nil {
		return err
	}
	token, err := enrollmentToken(*tokenFlag, *tokenFile)
	if err != nil {
		return err
	}
	if *server == "" || token == "" || (!*system && *ca == "") {
		return fmt.Errorf("enroll needs --server, --token-file, and --ca or --system-roots")
	}
	name := *host
	if name == "" {
		name, _ = os.Hostname()
	}
	product := brand.Load()
	enrolled, err := (&client.Client{Server: *server, Token: token, CAFile: *ca, SystemRoots: *system, DataDir: *data}).Enroll(name, runtime.GOOS, runtime.GOARCH, product.Version)
	if err != nil {
		return err
	}
	state := agent.State{
		Server: *server, Token: enrolled.Token, EndpointID: enrolled.EndpointID, SigningKey: enrolled.SigningKey,
		CertPEM: enrolled.CertPEM, KeyPEM: enrolled.KeyPEM, CAPEM: enrolled.CAPEM, CAFile: *ca, SystemRoots: *system,
		Policy: enrolled.Policy, Grants: enrolled.Grants,
	}
	if err := agent.Save(*data, state); err != nil {
		return err
	}
	fmt.Printf("Enrolled %s as %s\n", name, enrolled.EndpointID)
	return nil
}

func runAgent(args []string) error {
	return runAgentContext(context.Background(), args)
}

func runAgentContext(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	server := flags.String("server", "", "agent URL, for example https://127.0.0.1:8443")
	ca := flags.String("ca", "", "agent CA certificate")
	system := flags.Bool("system-roots", false, "trust the system certificate store")
	data := flags.String("data", "data/agent", "state directory")
	sysfs := flags.String("sysfs", "", "USB sysfs directory")
	once := flags.Bool("once", false, "scan once and exit")
	strict := flags.Bool("strict-usb-default-deny", false, "set USB authorized_default to 0")
	dry := flags.Bool("dry-run", runtime.GOOS == "windows", "report decisions without changing devices")
	enforce := flags.Bool("enforce", false, "allow USB enforcement; Windows stays in dry-run unless this is set")
	consoleURL := flags.String("console", "", "console URL the tray companion can open")
	wifi := flags.String("wifi-iface", "", "Wi-Fi interface to disable when policy blocks Wi-Fi")
	rules := flags.String("udev-rules", "", "where to write generated udev rules")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if logger, err := logfile.Open(logfile.AgentLogPath(), logfile.DefaultMaxBytes, logfile.DefaultKeep); err == nil {
		agentLog = logger
		defer logger.Close()
		logAgent("agent service started")
	}
	dryRun := *dry
	if *enforce {
		dryRun = false
	}
	if runtime.GOOS == "windows" && !*enforce {
		dryRun = true
	}
	state, err := agent.Load(*data)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		logAgent("agent state unavailable: %s", err.Error())
		return err
	}
	if *server != "" {
		state.Server = *server
	}
	if *ca != "" {
		state.CAFile = *ca
	}
	if *system {
		state.SystemRoots = true
	}
	if err := agent.Save(*data, state); err != nil {
		return err
	}
	if err := agent.SaveRuntime(*data, agent.Runtime{DryRun: dryRun, ConsoleURL: *consoleURL}); err != nil {
		return err
	}
	enforcer, err := platform.New(*sysfs, platform.Options{Strict: *strict, StrictPath: "/sys/module/usbcore/parameters/authorized_default", RulesPath: *rules, WifiName: *wifi, DryRun: dryRun})
	if err != nil {
		return err
	}
	if *once {
		return agent.RunOnce(*data, enforcer)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if stop, err := ipc.Start(ctx, ipc.DefaultPath(), agent.LocalHandler(*data, enforcer)); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		logAgent("ipc start failed: %s", err.Error())
	} else {
		defer stop()
	}
	wake := make(chan struct{}, 1)
	go func() {
		defer agent.RecoverPanic(logAgent, "usb watch")
		_ = enforcer.Watch(ctx, wake)
	}()
	return agent.RunLoop(ctx, *data, enforcer, agent.LoopOptions{
		Interval: 5 * time.Second,
		Wake:     wake,
		Log:      logAgent,
	})
}

func status(args []string) error {
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	socket := flags.String("ipc", "", "local service socket")
	if err := flags.Parse(args); err != nil {
		return err
	}
	resp, err := ipc.Call(*socket, ipc.Request{Op: "status"})
	if err != nil {
		return err
	}
	fmt.Printf("%s %s\n", resp.Hostname, resp.EndpointID)
	if resp.ScanMessage != "" {
		fmt.Println(resp.ScanMessage)
	}
	fmt.Printf("log %s\n", logfile.AgentLogPath())
	return nil
}

func request(args []string) error {
	flags := flag.NewFlagSet("request", flag.ContinueOnError)
	socket := flags.String("ipc", "", "local service socket")
	reason := flags.String("reason", "", "why this device is needed")
	minutes := flags.Int("minutes", 60, "how long to ask for")
	vendor := flags.String("vendor", "", "vendor id")
	productID := flags.String("product", "", "product id")
	serial := flags.String("serial", "", "serial number")
	class := flags.String("class", "storage", "device kind")
	name := flags.String("name", "USB device", "device name")
	upn := flags.String("user", "", "signed-in person")
	sid := flags.String("sid", "", "signed-in person sid")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *reason == "" {
		return fmt.Errorf("add --reason so an admin knows why this is needed")
	}
	_, err := ipc.Call(*socket, ipc.Request{
		Op: "request", Reason: *reason, Minutes: *minutes, VendorID: *vendor, ProductID: *productID,
		Serial: *serial, ClassName: *class, Name: *name, SubjectUPN: *upn, SubjectSID: *sid,
	})
	return err
}

func localUnlock(args []string) error {
	flags := flag.NewFlagSet("unlock", flag.ContinueOnError)
	socket := flags.String("ipc", "", "local service socket")
	code := flags.String("code", "", "offline token")
	vendor := flags.String("vendor", "", "vendor id")
	productID := flags.String("product", "", "product id")
	serial := flags.String("serial", "", "serial number")
	class := flags.String("class", "storage", "device kind")
	upn := flags.String("user", "", "signed-in person")
	sid := flags.String("sid", "", "signed-in person sid")
	if err := flags.Parse(args); err != nil {
		return err
	}
	resp, err := ipc.Call(*socket, ipc.Request{
		Op: "unlock", Code: *code, VendorID: *vendor, ProductID: *productID, Serial: *serial, ClassName: *class,
		SubjectUPN: *upn, SubjectSID: *sid,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Unlocked until %s\n", resp.ExpiresAt)
	return nil
}

func syncPolicy(args []string) error {
	flags := flag.NewFlagSet("sync", flag.ContinueOnError)
	socket := flags.String("ipc", "", "local service socket")
	if err := flags.Parse(args); err != nil {
		return err
	}
	resp, err := ipc.Call(*socket, ipc.Request{Op: "sync"})
	if resp.Detail != "" && err == nil {
		fmt.Println(resp.Detail)
	}
	return err
}

func confirmKeyboard(args []string) error {
	flags := flag.NewFlagSet("confirm-keyboard", flag.ContinueOnError)
	data := flags.String("data", "data/agent", "state directory")
	instance := flags.String("instance", "", "instance id of the one console keyboard")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*instance) == "" {
		return fmt.Errorf("confirm-keyboard needs --instance for the keyboard that is already attached")
	}
	return agent.ConfirmKeyboard(*data, strings.TrimSpace(*instance))
}

func importSignatures(args []string) error {
	flags := flag.NewFlagSet("import-signatures", flag.ContinueOnError)
	file := flags.String("file", "", "signature bundle copied from an online machine")
	sum := flags.String("sha256", "", "expected SHA-256 checksum")
	dir := flags.String("dir", "", "local signature directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*file) == "" {
		return fmt.Errorf("import-signatures needs --file")
	}
	target := strings.TrimSpace(*dir)
	if target == "" {
		target = scan.ResolveSignatureDir("")
	}
	imported, err := scan.ImportBundle(target, *file, strings.TrimSpace(*sum))
	if err != nil {
		return err
	}
	fmt.Printf("Imported %s %s %s\n", imported.Engine, imported.Version, imported.SHA256)
	return nil
}
