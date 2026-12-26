//go:build windows

package main

import (
	"encoding/json"
)

func openRequestWizard() {
	focusRequest()
}

func openRequestForPending() {
	focusRequest()
	event := getPendingRequest()
	if pending, ok := readPendingPrefill(); ok {
		event = pending
		setPendingRequest(pending)
	}
	if event.VendorID == "" && event.Serial == "" && event.Name == "" {
		return
	}
	payload, err := json.Marshal(map[string]string{
		"vendorId": event.VendorID, "productId": event.ProductID, "serial": event.Serial,
		"name": event.Name, "className": event.Class,
	})
	if err != nil {
		return
	}
	evalJS("window.portcrestPrefillRequest(" + string(payload) + ")")
}
