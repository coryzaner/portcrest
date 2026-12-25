package tray

// Box is a DPI-scaled rectangle in physical pixels.
type Box struct {
	Left, Top, Right, Bottom int
	Width, Height            int
}

// Layout is the PortCrest tray window geometry at one client size and DPI.
type Layout struct {
	Width, Height, DPI, Margin, Gap int
	Mode, Sync, Console, Hide       Box
	Tabs                            [4]Box
	FilterAll, FilterBlocked        Box
	FilterAllowed, RequestSelected  Box
	Activity                        Box
	Submit, UnlockApply             Box
}

// Scale converts a 96-DPI pixel value to the current Windows DPI.
func Scale(px, dpi int) int {
	if dpi <= 0 {
		dpi = 96
	}
	return (px*dpi + 48) / 96
}

func box(left, top, width, height int) Box {
	return Box{Left: left, Top: top, Right: left + width, Bottom: top + height, Width: width, Height: height}
}

// ComputeLayout places the header, tabs, and action buttons so labels stay
// fully visible at 100%, 125%, and 150% Windows scaling.
func ComputeLayout(width, height, dpi int) Layout {
	if dpi <= 0 {
		dpi = 96
	}
	if width <= 0 {
		width = Scale(1040, dpi)
	}
	if height <= 0 {
		height = Scale(760, dpi)
	}
	margin := Scale(24, dpi)
	gap := Scale(12, dpi)
	btnH := Scale(32, dpi)
	hideW := Scale(124, dpi)
	consoleW := Scale(132, dpi)
	syncW := Scale(156, dpi)
	modeW := Scale(128, dpi)
	headerY := Scale(18, dpi)

	hide := box(width-margin-hideW, headerY, hideW, btnH)
	console := box(hide.Left-gap-consoleW, headerY, consoleW, btnH)
	sync := box(console.Left-gap-syncW, headerY, syncW, btnH)
	mode := box(sync.Left-gap-modeW, headerY+Scale(4, dpi), modeW, Scale(24, dpi))

	tabY := Scale(84, dpi)
	tabH := Scale(36, dpi)
	tabGap := gap
	tabW := (width - 2*margin - 3*tabGap) / 4
	var tabs [4]Box
	for i := 0; i < 4; i++ {
		tabs[i] = box(margin+i*(tabW+tabGap), tabY, tabW, tabH)
	}

	filterY := Scale(140, dpi)
	filterH := Scale(30, dpi)
	allW := Scale(72, dpi)
	blockedW := Scale(96, dpi)
	allowedW := Scale(96, dpi)
	requestW := Scale(248, dpi)
	all := box(margin, filterY, allW, filterH)
	blocked := box(all.Right+gap, filterY, blockedW, filterH)
	allowed := box(blocked.Right+gap, filterY, allowedW, filterH)
	request := box(width-margin-requestW, filterY, requestW, filterH)

	activityTop := filterY + filterH + gap
	activityBottom := height - Scale(56, dpi)
	activity := box(margin, activityTop, width-2*margin, activityBottom-activityTop)

	submit := box(width-margin-Scale(180, dpi), height-Scale(168, dpi), Scale(180, dpi), Scale(34, dpi))
	unlock := box(width-margin-Scale(200, dpi), height-Scale(168, dpi), Scale(200, dpi), Scale(34, dpi))

	return Layout{
		Width: width, Height: height, DPI: dpi, Margin: margin, Gap: gap,
		Mode: mode, Sync: sync, Console: console, Hide: hide, Tabs: tabs,
		FilterAll: all, FilterBlocked: blocked, FilterAllowed: allowed, RequestSelected: request,
		Activity: activity, Submit: submit, UnlockApply: unlock,
	}
}
