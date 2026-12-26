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
		if layout.Export.Width < Scale(72, dpi) {
			t.Fatalf("dpi %d export too narrow: %d", dpi, layout.Export.Width)
		}
		if layout.CopyID.Width < Scale(48, dpi) {
			t.Fatalf("dpi %d copy too narrow: %d", dpi, layout.CopyID.Width)
		}
		if layout.Subtitle.Bottom > layout.KPI[0].Top {
			t.Fatalf("dpi %d subtitle overlaps overview cards", dpi)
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
		cols := ActivityColumnWidths(layout.Activity.Width, dpi)
		sum := 0
		for _, width := range cols {
			if width <= 0 {
				t.Fatalf("dpi %d zero column %#v", dpi, cols)
			}
			sum += width
		}
		if sum > layout.Activity.Width {
			t.Fatalf("dpi %d columns %d overflow table %d", dpi, sum, layout.Activity.Width)
		}
		if cols[4] < Scale(64, dpi) {
			t.Fatalf("dpi %d time column too small: %d", dpi, cols[4])
		}
	}
}

func TestCopyAndExportStayReadableAtNarrowWidths(t *testing.T) {
	for _, width := range []int{1024, 1280, 1440} {
		layout := ComputeLayout(width, 800, 96)
		if layout.CopyID.Width < 48 || layout.Export.Width < 72 {
			t.Fatalf("width %d copy %d export %d", width, layout.CopyID.Width, layout.Export.Width)
		}
		if layout.Export.Right > layout.Width-layout.Margin {
			t.Fatalf("width %d export clips", width)
		}
	}
}

func TestWizardCentersOnOwnerAndStaysOnScreen(t *testing.T) {
	x, y := CenteredOver(100, 80, 1280, 800, 720, 560, 0, 0, 1920, 1080)
	if x < 0 || y < 0 {
		t.Fatalf("wizard spawned off-screen at %d,%d", x, y)
	}
	if x+720 > 1920 || y+560 > 1080 {
		t.Fatalf("wizard overflowed screen at %d,%d", x, y)
	}
	offX, offY := CenteredOver(-40, -20, 800, 600, 720, 560, 0, 0, 1280, 720)
	if offX < 0 || offY < 0 {
		t.Fatalf("clamped wizard still off-screen at %d,%d", offX, offY)
	}
}
