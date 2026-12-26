package agent

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

const stopAuthTTL = 2 * time.Minute

var (
	stopMu       sync.Mutex
	stopNonce    []byte
	stopMAC      string
	stopIssuedAt time.Time
)

func processStopNonce() []byte {
	stopMu.Lock()
	defer stopMu.Unlock()
	if len(stopNonce) == 32 {
		return append([]byte{}, stopNonce...)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		panic("stop nonce")
	}
	stopNonce = nonce
	return append([]byte{}, stopNonce...)
}

func issueStopToken() string {
	nonce := processStopNonce()
	mac := hmac.New(sha256.New, nonce)
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = mac.Write([]byte("portcrest-stop|" + stamp))
	token := hex.EncodeToString(mac.Sum(nil))
	stopMu.Lock()
	stopMAC = token
	stopIssuedAt = time.Now().UTC()
	stopMu.Unlock()
	return token
}

func consumeStopToken() bool {
	stopMu.Lock()
	defer stopMu.Unlock()
	if stopMAC == "" || time.Since(stopIssuedAt) > stopAuthTTL {
		stopMAC = ""
		return false
	}
	stopMAC = ""
	return true
}

func resetStopTokenForTest() {
	stopMu.Lock()
	stopMAC = ""
	stopIssuedAt = time.Time{}
	stopMu.Unlock()
}
