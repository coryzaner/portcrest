package client

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

type Client struct {
	Server      string
	Token       string
	CAFile      string
	CAPEM       string
	CertPEM     string
	KeyPEM      string
	SystemRoots bool
}

type Enrolled struct {
	EndpointID string
	Token      string
	SigningKey string
	CertPEM    string
	CAPEM      string
	Policy     policy.Document
	Grants     []policy.Grant
	KeyPEM     string
}

type SignatureNotice struct {
	ID          string `json:"id"`
	Engine      string `json:"engine"`
	Version     string `json:"version"`
	SHA256      string `json:"sha256"`
	PublishedAt string `json:"publishedAt"`
	SizeBytes   int64  `json:"sizeBytes"`
	Path        string `json:"path"`
}

type PolicyBundle struct {
	Policy         policy.Document
	Grants         []policy.Grant
	Subjects       []policy.AccessUser
	Compliance     string
	PolicyID       string
	PolicyName     string
	Signatures     *SignatureNotice
	YaraSignatures *SignatureNotice
	Signed         string
	Signature      []byte
	SigningKey     []byte
}

type Event struct {
	ClientEventID string        `json:"clientEventId"`
	ObservedAt    string        `json:"observedAt"`
	Type          string        `json:"type"`
	Decision      string        `json:"decision"`
	RuleID        string        `json:"ruleId"`
	Detail        string        `json:"detail"`
	Device        policy.Device `json:"device"`
}

func (c *Client) Enroll(hostname, osName, osVersion, agentVersion string) (Enrolled, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Enrolled{}, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Enrolled{}, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: hostname}}, key)
	if err != nil {
		return Enrolled{}, err
	}
	body, _ := json.Marshal(map[string]string{
		"hostname": hostname, "os": osName, "osVersion": osVersion, "agentVersion": agentVersion,
		"csrPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	})
	response, err := c.do(http.MethodPost, "/api/v1/enroll", body, false)
	if err != nil {
		return Enrolled{}, err
	}
	var payload struct {
		EndpointID string `json:"endpointId"`
		Token      string `json:"token"`
		SigningKey string `json:"signingKey"`
		CertPEM    string `json:"certPem"`
		CAPEM      string `json:"caPem"`
		Policy     struct {
			Policy policy.Document `json:"policy"`
			Grants []policy.Grant  `json:"grants"`
		} `json:"policy"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(response, &payload); err != nil {
		return Enrolled{}, err
	}
	if payload.Error != "" || payload.EndpointID == "" {
		if payload.Error == "" {
			payload.Error = "enrollment failed"
		}
		return Enrolled{}, fmt.Errorf("%s", payload.Error)
	}
	return Enrolled{
		EndpointID: payload.EndpointID, Token: payload.Token, SigningKey: payload.SigningKey,
		CertPEM: payload.CertPEM, CAPEM: payload.CAPEM, Policy: payload.Policy.Policy, Grants: payload.Policy.Grants,
		KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})),
	}, nil
}

type ConsoleSession struct {
	UPN      string `json:"upn"`
	SID      string `json:"sid"`
	Name     string `json:"name"`
	ObjectID string `json:"objectId"`
	Source   string `json:"source"`
	Locked   bool   `json:"locked"`
	Active   bool   `json:"active"`
}

func (c *Client) Policy() (policy.Document, []policy.Grant, error) {
	bundle, err := c.PolicyFor(nil, nil)
	return bundle.Policy, bundle.Grants, err
}

func (c *Client) PolicyFor(sessions []ConsoleSession, pinned []byte) (PolicyBundle, error) {
	body, _ := json.Marshal(map[string]any{"sessions": sessions})
	response, err := c.do(http.MethodPost, "/api/v1/agent/policy", body, true)
	if err != nil {
		return PolicyBundle{}, err
	}
	var payload struct {
		Signed     string `json:"signed"`
		Signature  string `json:"signature"`
		SigningKey string `json:"signingKey"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(response, &payload); err != nil {
		return PolicyBundle{}, err
	}
	if payload.Error != "" {
		return PolicyBundle{}, fmt.Errorf("%s", payload.Error)
	}
	key, err := base64.StdEncoding.DecodeString(payload.SigningKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return PolicyBundle{}, fmt.Errorf("policy signing key was rejected")
	}
	if len(pinned) > 0 && (len(pinned) != len(key) || subtle.ConstantTimeCompare(pinned, key) != 1) {
		return PolicyBundle{}, fmt.Errorf("policy signing key does not match the pinned key")
	}
	signature, err := base64.StdEncoding.DecodeString(payload.Signature)
	if err != nil || !ed25519.Verify(key, []byte(payload.Signed), signature) {
		return PolicyBundle{}, fmt.Errorf("policy signature was rejected")
	}
	var signed struct {
		Policy         policy.Document     `json:"policy"`
		Grants         []policy.Grant      `json:"grants"`
		Subjects       []policy.AccessUser `json:"subjects"`
		Compliance     string              `json:"compliance"`
		PolicyID       string              `json:"policyId"`
		PolicyName     string              `json:"policyName"`
		Signatures     *SignatureNotice    `json:"signatures"`
		YaraSignatures *SignatureNotice    `json:"yaraSignatures"`
	}
	if err := json.Unmarshal([]byte(payload.Signed), &signed); err != nil {
		return PolicyBundle{}, fmt.Errorf("policy signature was rejected")
	}
	return PolicyBundle{
		Policy: signed.Policy, Grants: signed.Grants, Subjects: signed.Subjects, Compliance: signed.Compliance,
		PolicyID: signed.PolicyID, PolicyName: signed.PolicyName,
		Signatures: signed.Signatures, YaraSignatures: signed.YaraSignatures,
		Signed: payload.Signed, Signature: signature, SigningKey: key,
	}, nil
}

func (c *Client) Events(events []Event) ([]string, error) {
	if len(events) == 0 {
		return nil, nil
	}
	body, _ := json.Marshal(map[string]any{"events": events})
	response, err := c.do(http.MethodPost, "/api/v1/agent/events", body, true)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Accepted []struct {
			ClientEventID string `json:"clientEventId"`
		} `json:"accepted"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(response, &payload); err != nil {
		return nil, err
	}
	if payload.Error != "" {
		return nil, fmt.Errorf("%s", payload.Error)
	}
	ids := make([]string, 0, len(payload.Accepted))
	for _, item := range payload.Accepted {
		if item.ClientEventID != "" {
			ids = append(ids, item.ClientEventID)
		}
	}
	return ids, nil
}

func (c *Client) Inventory(devices []policy.Device) error {
	body, _ := json.Marshal(map[string]any{"devices": devices})
	_, err := c.do(http.MethodPost, "/api/v1/agent/inventory", body, true)
	return err
}

type UsageRecord struct {
	ObservedAt string `json:"observedAt"`
	VendorID   string `json:"vendorId"`
	ProductID  string `json:"productId"`
	Serial     string `json:"serial"`
	Bytes      int64  `json:"bytes"`
	Access     string `json:"access"`
}

func (c *Client) Usage(records []UsageRecord) error {
	body, _ := json.Marshal(map[string]any{"records": records})
	_, err := c.do(http.MethodPost, "/api/v1/agent/usage", body, true)
	return err
}

const SignatureDownloadLimit = 256 << 20

type AppliedPolicy struct {
	Version          int
	Hash             string
	SyncGeneration   int
	SignatureSHA256  string
	SignatureVersion string
	YaraSHA256       string
	YaraVersion      string
}

func (c *Client) Heartbeat(version, entraDeviceID string, adGroups []string, reportGroups bool, applied *AppliedPolicy) error {
	payload := map[string]any{"agentVersion": version, "entraDeviceId": entraDeviceID}
	if reportGroups {
		if adGroups == nil {
			adGroups = []string{}
		}
		payload["adGroups"] = adGroups
	}
	if applied != nil && applied.Hash != "" {
		payload["appliedPolicyVersion"] = applied.Version
		payload["appliedPolicyHash"] = applied.Hash
		payload["syncGeneration"] = applied.SyncGeneration
	}
	if applied != nil && applied.SignatureSHA256 != "" {
		payload["signatureSha256"] = applied.SignatureSHA256
		payload["signatureVersion"] = applied.SignatureVersion
	}
	if applied != nil && applied.YaraSHA256 != "" {
		payload["yaraSignatureSha256"] = applied.YaraSHA256
		payload["yaraSignatureVersion"] = applied.YaraVersion
	}
	body, _ := json.Marshal(payload)
	_, err := c.do(http.MethodPost, "/api/v1/agent/heartbeat", body, true)
	return err
}

func (c *Client) Request(reason string, minutes int, device policy.Device, user policy.AccessUser) error {
	body, _ := json.Marshal(map[string]any{
		"reason": reason, "minutes": minutes, "vendorId": device.VendorID, "productId": device.ProductID,
		"serial": device.Serial, "className": device.Class, "name": device.Name, "clientRequestId": device.Serial + device.VendorID,
		"subjectUpn": user.UPN, "subjectSid": user.SID,
	})
	response, err := c.do(http.MethodPost, "/api/v1/agent/access", body, true)
	if err != nil {
		return err
	}
	var payload struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(response, &payload)
	if payload.Error != "" {
		return fmt.Errorf("%s", payload.Error)
	}
	return nil
}

func (c *Client) ReportUnlock(code string, device policy.Device) error {
	body, _ := json.Marshal(map[string]string{"code": code, "vendorId": device.VendorID, "productId": device.ProductID, "serial": device.Serial, "className": device.Class})
	response, err := c.do(http.MethodPost, "/api/v1/agent/unlock", body, true)
	if err != nil {
		return err
	}
	var payload struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(response, &payload)
	if payload.Error != "" {
		return fmt.Errorf("%s", payload.Error)
	}
	return nil
}

func (c *Client) refresh() error {
	response, err := c.doOnce(http.MethodPost, "/api/v1/agent/refresh", []byte("{}"), true, true, 1<<20)
	if err != nil {
		return err
	}
	var payload struct {
		Token string `json:"token"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(response, &payload); err != nil {
		return err
	}
	if payload.Error != "" || payload.Token == "" {
		if payload.Error == "" {
			payload.Error = "token refresh failed"
		}
		return fmt.Errorf("%s", payload.Error)
	}
	c.Token = payload.Token
	return nil
}

func (c *Client) Download(path string) ([]byte, error) {
	if err := safeSignaturePath(path); err != nil {
		return nil, err
	}
	return c.doLimited(http.MethodGet, path, nil, true, SignatureDownloadLimit)
}

func safeSignaturePath(path string) error {
	if strings.Contains(path, "..") || strings.Contains(path, "\\") || strings.Contains(path, "://") || strings.ContainsAny(path, "?\n\r") {
		return fmt.Errorf("signature download path was rejected")
	}
	if path == "/api/v1/agent/signatures/active" || path == "/gateway/v1/signatures/active" {
		return nil
	}
	const prefix = "/api/v1/agent/signatures/"
	if !strings.HasPrefix(path, prefix) {
		return fmt.Errorf("signature download path was rejected")
	}
	for _, r := range strings.TrimPrefix(path, prefix) {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return fmt.Errorf("signature download path was rejected")
		}
	}
	return nil
}

func (c *Client) do(method, path string, body []byte, clientCert bool) ([]byte, error) {
	return c.doOnce(method, path, body, clientCert, false, 1<<20)
}

func (c *Client) doLimited(method, path string, body []byte, clientCert bool, limit int64) ([]byte, error) {
	return c.doOnce(method, path, body, clientCert, false, limit)
}

func (c *Client) doOnce(method, path string, body []byte, clientCert bool, retried bool, limit int64) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequest(method, c.Server+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		request.Header.Set("content-type", "application/json")
	}
	if c.Token != "" {
		request.Header.Set("authorization", "Bearer "+c.Token)
	}
	httpClient := &http.Client{
		Timeout:   20 * time.Second,
		Transport: &http.Transport{TLSClientConfig: c.tlsConfig(clientCert)},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if limit <= 0 {
		limit = 1 << 20
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(payload)) > limit {
		return nil, fmt.Errorf("the response is too large")
	}
	if response.StatusCode == http.StatusUnauthorized && !retried && clientCert && c.CertPEM != "" && c.KeyPEM != "" {
		if err := c.refresh(); err == nil {
			return c.doOnce(method, path, body, clientCert, true, limit)
		}
	}
	if response.StatusCode >= 300 {
		var parsed struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(payload, &parsed)
		if parsed.Error == "" {
			parsed.Error = response.Status
		}
		return nil, fmt.Errorf("%s", parsed.Error)
	}
	return payload, nil
}

func (c *Client) tlsConfig(clientCert bool) *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if !c.SystemRoots {
		pool := x509.NewCertPool()
		pemBytes := []byte(c.CAPEM)
		if c.CAFile != "" {
			if file, err := os.ReadFile(c.CAFile); err == nil {
				pemBytes = file
			}
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			config.RootCAs = x509.NewCertPool()
		} else {
			config.RootCAs = pool
		}
	}
	if clientCert && c.CertPEM != "" && c.KeyPEM != "" {
		if pair, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM)); err == nil {
			config.Certificates = []tls.Certificate{pair}
		}
	}
	return config
}
