package tray

import "testing"

func TestHeaderLayoutKeepsModeBadgeAndButtonsApartAtCommonDPI(t *testing.T) {
	for _, dpi := range []int{96, 120, 144} {
		layout := ComputeLayout(Scale(1040, dpi), Scale(760, dpi), dpi)
		if layout.Mode.Right+layout.Gap > layout.Sync.Left {
			t.Fatalf("dpi %d mode %#v overlaps sync %#v", dpi, layout.Mode, layout.Sync)
		}
		if layout.Sync.Right+layout.Gap > layout.Console.Left {
			t.Fatalf("dpi %d sync overlaps console", dpi)
		}
		if layout.Console.Right+layout.Gap > layout.Hide.Left {
			t.Fatalf("dpi %d console overlaps hide", dpi)
		}
		if layout.Hide.Right > layout.Width-layout.Margin {
			t.Fatalf("dpi %d hide clips: %#v width %d", dpi, layout.Hide, layout.Width)
		}
		if layout.Mode.Width < Scale(110, dpi) {
			t.Fatalf("dpi %d mode badge too narrow: %#v", dpi, layout.Mode)
		}
	}
}

func TestFilterAndTabButtonsHaveRoomForTheirLabels(t *testing.T) {
	for _, dpi := range []int{96, 120, 144} {
		layout := ComputeLayout(Scale(1040, dpi), Scale(760, dpi), dpi)
		if layout.RequestSelected.Width < Scale(220, dpi) {
			t.Fatalf("dpi %d request-selected button too narrow: %#v", dpi, layout.RequestSelected)
		}
		if layout.FilterAllowed.Right+layout.Gap > layout.RequestSelected.Left {
			t.Fatalf("dpi %d allowed filter overlaps request button", dpi)
		}
		if layout.RequestSelected.Right > layout.Width-layout.Margin {
			t.Fatalf("dpi %d request-selected clips", dpi)
		}
		if len(layout.Tabs) != 4 {
			t.Fatalf("tabs %#v", layout.Tabs)
		}
		for i, tab := range layout.Tabs {
			if tab.Width < Scale(140, dpi) {
				t.Fatalf("dpi %d tab %d too narrow: %#v", dpi, i, tab)
			}
			if i > 0 && layout.Tabs[i-1].Right+layout.Gap > tab.Left {
				t.Fatalf("dpi %d tabs overlap", dpi)
			}
		}
		if layout.Tabs[3].Right > layout.Width-layout.Margin {
			t.Fatalf("dpi %d last tab clips", dpi)
		}
	}
}

func TestActivityLogUsesTheTabBodyWithoutClipping(t *testing.T) {
	layout := ComputeLayout(1040, 760, 96)
	if layout.Activity.Width < 900 || layout.Activity.Height < 280 {
		t.Fatalf("activity %#v", layout.Activity)
	}
	if layout.Activity.Right > layout.Width-layout.Margin {
		t.Fatalf("activity clips %#v", layout.Activity)
	}
}
