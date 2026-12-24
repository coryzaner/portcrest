package platform

import "os"

// LiveUSBMode reports how the agent disables devices that are already installed.
// Unset means storage only. 0 writes policy and does not disable a live device. 1 also disables other blocked classes and is not a BadUSB control.
func LiveUSBMode() string {
	switch os.Getenv("USBC_LIVE_USB") {
	case "0":
		return "off"
	case "1":
		return "all"
	default:
		return "storage"
	}
}

func FilterLiveDisable(class string) bool {
	switch LiveUSBMode() {
	case "off":
		return false
	case "all":
		return class != "hub"
	default:
		return class == "storage" || class == "volume"
	}
}

func HomeEdition(edition string) bool {
	switch edition {
	case "Core", "CoreN", "CoreSingleLanguage", "CoreCountrySpecific", "Home":
		return true
	default:
		return false
	}
}
