package tray

import "testing"

func TestSidebarAndHeaderStayApartAtCommonDPI(t *testing.T) {
	for _, dpi := range []int{96, 120, 144} {
		layout := ComputeLayout(Scale(1280, dpi), Scale(800, dpi), dpi)
		if layout.Sidebar.Right >= layout.Title.Left {
			t.Fatalf("dpi %d sidebar overlaps title", dpi)
		}
		if layout.Mode.Right+layout.Gap > layout.Sync.Left {
			t.Fatalf("dpi %d mode overlaps sync", dpi)
		}
		if layout.Sync.Right+layout.Gap > layout.Export.Left {
			t.Fatalf("dpi %d sync overlaps export", dpi)
		}
		if layout.Export.Right > layout.Width-layout.Margin {
			t.Fatalf("dpi %d export clips", dpi)
		}
		if len(layout.Nav) != 5 {
			t.Fatalf("nav %#v", layout.Nav)
		}
		if layout.Nav[4].Bottom > layout.EndpointCard.Top {
			t.Fatalf("dpi %d nav overlaps endpoint card", dpi)
		}
	}
}

func TestOverviewColumnsHaveRoom(t *testing.T) {
	for _, dpi := range []int{96, 120, 144} {
		layout := ComputeLayout(Scale(1280, dpi), Scale(800, dpi), dpi)
		if layout.KPI[2].Right+layout.Gap > layout.Quick.Left {
			t.Fatalf("dpi %d KPI overlaps quick access", dpi)
		}
		if layout.FilterAllowed.Right > layout.Activity.Right {
			t.Fatalf("dpi %d filters clip", dpi)
		}
		if layout.Activity.Bottom > layout.StatusBar.Top {
			t.Fatalf("dpi %d activity overlaps status bar", dpi)
		}
		if layout.Activity.Width < Scale(420, dpi) || layout.Activity.Height < Scale(220, dpi) {
			t.Fatalf("dpi %d activity too small: %#v", dpi, layout.Activity)
		}
		if layout.Submit.Bottom > layout.Unlock.Top {
			t.Fatalf("dpi %d submit overlaps unlock", dpi)
		}
	}
}
