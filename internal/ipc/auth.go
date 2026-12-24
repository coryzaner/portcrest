package ipc

import (
	"errors"
	"strings"
)

func Authorize(peer Peer) error {
	if !peer.OK || peer.PID <= 0 {
		return errors.New("the caller could not be verified")
	}
	switch strings.ToUpper(strings.TrimSpace(peer.SID)) {
	case "S-1-5-7", "S-1-0-0":
		return errors.New("the caller could not be verified")
	default:
		return nil
	}
}
