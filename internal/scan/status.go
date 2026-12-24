package scan

// WaitingMessage is the end-user copy shown while a drive is held for the pre-mount scan.
const WaitingMessage = "Please wait, scanning device before mounting..."

type Status struct {
	Phase        string `json:"phase"`
	Message      string `json:"message"`
	Progress     int    `json:"progress"`
	Outcome      string `json:"outcome"`
	Threat       string `json:"threat,omitempty"`
	Engine       string `json:"engine,omitempty"`
	FilesScanned int    `json:"filesScanned,omitempty"`
}

type Sink interface {
	Emit(Status)
}

// DefaultSink receives status for the local CLI, tray, and toast hooks. Nil is a no-op.
var DefaultSink Sink

func Emit(status Status) {
	if DefaultSink != nil {
		DefaultSink.Emit(status)
	}
}

func WaitingStatus() Status {
	return Status{Phase: "scanning", Message: WaitingMessage, Progress: 35, Outcome: "scanning"}
}

func StatusFrom(rel Release, result Result) Status {
	switch rel.Outcome {
	case "clean":
		return Status{Phase: "clean", Message: "Scan finished clean. The drive is mounted.", Progress: 100, Outcome: "clean", Engine: result.Engine, FilesScanned: result.FilesScanned}
	case "infected":
		threat := rel.Threat
		if threat == "" {
			threat = "unknown"
		}
		return Status{Phase: "infected", Message: "The drive is blocked and quarantined. Threat: " + threat, Progress: 100, Outcome: "infected", Threat: threat, Engine: result.Engine, FilesScanned: result.FilesScanned}
	case "exempt":
		return Status{Phase: "exempt", Message: "An audited scan exception applied. " + rel.Summary, Progress: 100, Outcome: "exempt", Engine: result.Engine}
	case "incomplete":
		return Status{Phase: "error", Message: "The drive is blocked. The scan did not finish.", Progress: 100, Outcome: "incomplete", Engine: result.Engine}
	default:
		return Status{Phase: "error", Message: "The drive is blocked. The scan failed or the signatures are too old.", Progress: 100, Outcome: "failed", Engine: result.Engine}
	}
}
