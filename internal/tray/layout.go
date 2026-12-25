package tray

// Box is a DPI-scaled rectangle in physical pixels.
type Box struct {
	Left, Top, Right, Bottom int
	Width, Height            int
}

// Layout is the PortCrest tray window geometry at one client size and DPI.
type Layout struct {
	Width, Height, DPI, Margin, Gap int
	Sidebar, StatusBar              Box
	Brand, Version                  Box
	Nav                             [5]Box
	EndpointCard, CopyID            Box
	Title, Subtitle, Mode, Sync, Export Box
	KPI                             [3]Box
	Search, FilterAll, FilterBlocked, FilterAllowed Box
	Activity                        Box
	Quick, DeviceBox, Reason        Box
	Duration                        [4]Box
	Submit, Unlock, ApplyUnlock     Box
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

// ComputeLayout places the sidebar, overview KPIs, activity table, and quick-access panel.
func ComputeLayout(width, height, dpi int) Layout {
	if dpi <= 0 {
		dpi = 96
	}
	if width <= 0 {
		width = Scale(1280, dpi)
	}
	if height <= 0 {
		height = Scale(800, dpi)
	}
	margin := Scale(20, dpi)
	gap := Scale(12, dpi)
	sideW := Scale(248, dpi)
	statusH := Scale(36, dpi)
	sidebar := box(0, 0, sideW, height)
	status := box(sideW, height-statusH, width-sideW, statusH)
	brand := box(Scale(20, dpi), Scale(18, dpi), Scale(168, dpi), Scale(28, dpi))
	version := box(Scale(168, dpi), Scale(20, dpi), Scale(64, dpi), Scale(22, dpi))
	navY := Scale(72, dpi)
	navH := Scale(40, dpi)
	var nav [5]Box
	for i := 0; i < 5; i++ {
		nav[i] = box(Scale(12, dpi), navY+i*(navH+Scale(6, dpi)), sideW-Scale(24, dpi), navH)
	}
	endpoint := box(Scale(12, dpi), height-Scale(108, dpi), sideW-Scale(24, dpi), Scale(88, dpi))
	copyID := box(endpoint.Right-Scale(32, dpi), endpoint.Top+Scale(40, dpi), Scale(24, dpi), Scale(24, dpi))

	mainLeft := sideW + margin
	mainRight := width - margin
	quickW := Scale(300, dpi)
	quick := box(mainRight-quickW, Scale(88, dpi), quickW, height-statusH-Scale(104, dpi))
	contentRight := quick.Left - gap

	title := box(mainLeft, Scale(18, dpi), Scale(280, dpi), Scale(28, dpi))
	subtitle := box(mainLeft, Scale(46, dpi), contentRight-mainLeft, Scale(20, dpi))
	export := box(mainRight-Scale(36, dpi), Scale(20, dpi), Scale(32, dpi), Scale(32, dpi))
	sync := box(export.Left-gap-Scale(112, dpi), Scale(20, dpi), Scale(112, dpi), Scale(32, dpi))
	mode := box(sync.Left-gap-Scale(96, dpi), Scale(24, dpi), Scale(96, dpi), Scale(24, dpi))

	kpiY := Scale(88, dpi)
	kpiH := Scale(92, dpi)
	kpiW := (contentRight - mainLeft - 2*gap) / 3
	var kpi [3]Box
	for i := 0; i < 3; i++ {
		kpi[i] = box(mainLeft+i*(kpiW+gap), kpiY, kpiW, kpiH)
	}

	searchY := kpiY + kpiH + gap
	search := box(mainLeft, searchY, Scale(220, dpi), Scale(32, dpi))
	all := box(search.Right+gap, searchY, Scale(56, dpi), Scale(32, dpi))
	blocked := box(all.Right+Scale(6, dpi), searchY, Scale(80, dpi), Scale(32, dpi))
	allowed := box(blocked.Right+Scale(6, dpi), searchY, Scale(80, dpi), Scale(32, dpi))
	activity := box(mainLeft, search.Bottom+gap, contentRight-mainLeft, status.Top-search.Bottom-gap-margin)

	device := box(quick.Left+Scale(16, dpi), quick.Top+Scale(48, dpi), quick.Width-Scale(32, dpi), Scale(64, dpi))
	reason := box(quick.Left+Scale(16, dpi), device.Bottom+Scale(36, dpi), quick.Width-Scale(32, dpi), Scale(32, dpi))
	durW := (quick.Width - Scale(32, dpi) - 3*Scale(6, dpi)) / 4
	var duration [4]Box
	for i := 0; i < 4; i++ {
		duration[i] = box(quick.Left+Scale(16, dpi)+i*(durW+Scale(6, dpi)), reason.Bottom+Scale(36, dpi), durW, Scale(30, dpi))
	}
	submit := box(quick.Left+Scale(16, dpi), duration[0].Bottom+gap, quick.Width-Scale(32, dpi), Scale(36, dpi))
	unlock := box(quick.Left+Scale(16, dpi), submit.Bottom+Scale(40, dpi), quick.Width-Scale(32, dpi), Scale(32, dpi))
	apply := box(quick.Left+Scale(16, dpi), unlock.Bottom+gap, quick.Width-Scale(32, dpi), Scale(34, dpi))

	return Layout{
		Width: width, Height: height, DPI: dpi, Margin: margin, Gap: gap,
		Sidebar: sidebar, StatusBar: status, Brand: brand, Version: version, Nav: nav,
		EndpointCard: endpoint, CopyID: copyID, Title: title, Subtitle: subtitle,
		Mode: mode, Sync: sync, Export: export, KPI: kpi, Search: search,
		FilterAll: all, FilterBlocked: blocked, FilterAllowed: allowed, Activity: activity,
		Quick: quick, DeviceBox: device, Reason: reason, Duration: duration,
		Submit: submit, Unlock: unlock, ApplyUnlock: apply,
	}
}
