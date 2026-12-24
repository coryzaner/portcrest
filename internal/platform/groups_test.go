package platform

import "testing"

func TestParseDomainGroups(t *testing.T) {
	output := "S-1-5-32-544|BUILTIN\\Administrators\nS-1-5-21-1-2-3-513|DEMO\\Domain Users\nS-1-5-21-1-2-3-1105|DEMO\\Lab computers\nnot-a-sid|\n"
	got := ParseDomainGroups(output)
	want := []string{"S-1-5-21-1-2-3-513", `DEMO\Domain Users`, "S-1-5-21-1-2-3-1105", `DEMO\Lab computers`}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d got %q want %q", i, got[i], want[i])
		}
	}
}
