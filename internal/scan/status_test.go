package scan

import "testing"

func TestWaitingCopy(t *testing.T) {
	status := WaitingStatus()
	if status.Message != "Please wait, scanning device before mounting..." || status.Progress <= 0 {
		t.Fatal(status)
	}
	clean := StatusFrom(Release{Outcome: "clean"}, Result{Engine: "clamav", FilesScanned: 4})
	if clean.Phase != "clean" || clean.Progress != 100 {
		t.Fatal(clean)
	}
	infected := StatusFrom(Release{Outcome: "infected", Threat: "Test.Sample"}, Result{Engine: "clamav"})
	if infected.Phase != "infected" || infected.Threat != "Test.Sample" {
		t.Fatal(infected)
	}
	failed := StatusFrom(Release{Outcome: "failed"}, Result{})
	if failed.Phase != "error" || failed.Outcome != "failed" {
		t.Fatal(failed)
	}
}

type capture struct{ got []Status }

func (c *capture) Emit(status Status) { c.got = append(c.got, status) }

func TestEmit(t *testing.T) {
	prev := DefaultSink
	t.Cleanup(func() { DefaultSink = prev })
	sink := &capture{}
	DefaultSink = sink
	Emit(WaitingStatus())
	if len(sink.got) != 1 || sink.got[0].Message != WaitingMessage {
		t.Fatal(sink.got)
	}
}
