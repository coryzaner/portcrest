package unlock

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type Claims struct {
	Version    int    `json:"v"`
	EndpointID string `json:"endpointId"`
	SubjectUPN string `json:"subjectUpn"`
	SubjectSID string `json:"subjectSid"`
	VendorID   string `json:"vendorId"`
	ProductID  string `json:"productId"`
	Serial     string `json:"serial"`
	ClassName  string `json:"className"`
	ExpiryUnix uint32 `json:"exp"`
	Nonce      string `json:"nonce"`
}

func Verify(publicKey []byte, token string, now time.Time) (Claims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return Claims{}, fmt.Errorf("that code is not complete")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("that code is not complete")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return Claims{}, fmt.Errorf("that code is not complete")
	}
	if !ed25519.Verify(publicKey, payload, signature) {
		return Claims{}, fmt.Errorf("that code does not match this computer or device")
	}
	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Claims{}, fmt.Errorf("that code is not complete")
	}
	claims = normalize(claims)
	if claims.Version != 1 || claims.Nonce == "" || claims.EndpointID == "" || (claims.SubjectUPN == "" && claims.SubjectSID == "") {
		return Claims{}, fmt.Errorf("that code is not complete")
	}
	if uint32(now.Unix()) > claims.ExpiryUnix || claims.ExpiryUnix == 0 {
		return Claims{}, fmt.Errorf("that code has expired")
	}
	return claims, nil
}

func (c Claims) Matches(endpointID, vendor, product, serial, className, upn, sid string) bool {
	want := normalize(Claims{
		EndpointID: endpointID, VendorID: vendor, ProductID: product, Serial: serial, ClassName: className,
		SubjectUPN: upn, SubjectSID: sid,
	})
	if c.EndpointID != want.EndpointID || c.VendorID != want.VendorID || c.ProductID != want.ProductID || c.Serial != want.Serial || c.ClassName != want.ClassName {
		return false
	}
	if upn != "" && c.SubjectUPN != want.SubjectUPN {
		return false
	}
	if sid != "" && c.SubjectSID != want.SubjectSID {
		return false
	}
	return c.SubjectUPN != "" || c.SubjectSID != ""
}

func (c Claims) MatchesUser(upn, sid string) bool {
	upn = strings.ToLower(strings.TrimSpace(upn))
	sid = strings.TrimSpace(sid)
	if upn != "" && strings.EqualFold(c.SubjectUPN, upn) {
		return true
	}
	if sid != "" && c.SubjectSID == sid {
		return true
	}
	return false
}

func normalize(claims Claims) Claims {
	vendor, vendorOK := canonical(claims.VendorID)
	product, productOK := canonical(claims.ProductID)
	if !vendorOK {
		vendor = ""
	}
	if !productOK {
		product = ""
	}
	return Claims{
		Version: claims.Version, EndpointID: strings.TrimSpace(claims.EndpointID),
		SubjectUPN: strings.ToLower(strings.TrimSpace(claims.SubjectUPN)), SubjectSID: strings.TrimSpace(claims.SubjectSID),
		VendorID: vendor, ProductID: product, Serial: strings.TrimSpace(claims.Serial),
		ClassName: strings.ToLower(strings.TrimSpace(claims.ClassName)), ExpiryUnix: claims.ExpiryUnix, Nonce: strings.TrimSpace(claims.Nonce),
	}
}

func canonical(value string) (string, bool) {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "0x")
	if s == "" {
		return "", true
	}
	if len(s) > 4 {
		return "", false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	for len(s) < 4 {
		s = "0" + s
	}
	return s, true
}
