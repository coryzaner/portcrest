package dlp

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLabelsAndDetectorsStayRedacted(t *testing.T) {
	xml := `<?xml version="1.0"?><Properties xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
  <property name="MSIP_Label_11111111-2222-4333-8444-555555555555_Name"><vt:lpwstr>Confidential</vt:lpwstr></property>
  <property name="MSIP_Label_11111111-2222-4333-8444-555555555555_Enabled"><vt:lpwstr>true</vt:lpwstr></property>
  <property name="MSIP_Label_aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee_Name"><vt:lpwstr>Public</vt:lpwstr></property>
  <property name="MSIP_Label_aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee_Enabled"><vt:lpwstr>false</vt:lpwstr></property>
</Properties>`
	labels := ParseLabels([]byte(xml))
	if len(labels) != 2 {
		t.Fatalf("labels %+v", labels)
	}
	dir := t.TempDir()
	office := filepath.Join(dir, "note.docx")
	writeZip(t, office, map[string]string{
		"docProps/custom.xml": xml,
		"word/document.xml":   `<w:document><w:t>card 4111-1111-1111-1111 password = "s3cret!Key99" AKIAIOSFODNN7EXAMPLE ghp_abcdefghijklmnopqrstuvwxyz0123456789 api_key = "abcdEFGH1234wxyzTOKEN99" 123-45-6789 person@example.com -----BEGIN PRIVATE KEY-----</w:t></w:document>`,
	})
	rules := []Rule{
		{Kind: "purview-label", Enabled: true, Action: "block", LabelName: "Confidential", Name: "Confidential"},
		{Kind: "purview-label", Enabled: true, Action: "audit", LabelName: "Public", Name: "Public"},
		{Kind: "credit-card", Enabled: true, Action: "block", Name: "Credit card"},
		{Kind: "password", Enabled: true, Action: "audit", Name: "Password"},
		{Kind: "aws-token", Enabled: true, Action: "block", Name: "Cloud token"},
		{Kind: "github-token", Enabled: true, Action: "block", Name: "Source token"},
		{Kind: "api-token", Enabled: true, Action: "audit", Name: "API token"},
		{Kind: "ssn", Enabled: true, Action: "block", Name: "SSN"},
		{Kind: "email", Enabled: true, Action: "audit", Name: "Email"},
		{Kind: "private-key", Enabled: true, Action: "block", Name: "Private key"},
	}
	found, err := InspectPath(office, rules)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]Finding{}
	for _, item := range found {
		kinds[item.Detector] = item
	}
	for _, kind := range []string{"purview-label", "credit-card", "password", "aws-token", "github-token", "api-token", "ssn", "email", "private-key"} {
		if _, ok := kinds[kind]; !ok {
			t.Fatalf("missing %s in %+v", kind, found)
		}
	}
	if kinds["purview-label"].Action != "block" || kinds["password"].Action != "audit" {
		t.Fatalf("actions %+v", found)
	}
	blob := strings.Join(jsons(found), "\n")
	for _, secret := range []string{"4111-1111-1111-1111", "4111111111111111", "s3cret!Key99", "AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "abcdEFGH1234wxyzTOKEN99", "123-45-6789", "person@example.com"} {
		if strings.Contains(blob, secret) {
			t.Fatalf("raw value leaked: %s\n%s", secret, blob)
		}
	}
	plain := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(plain, []byte("no secrets here"), 0o600); err != nil {
		t.Fatal(err)
	}
	clean, err := InspectPath(plain, rules)
	if err != nil || len(clean) != 0 {
		t.Fatalf("clean %+v %v", clean, err)
	}
	pdf := []byte("%PDF-1.4\n/MSIP_Label_11111111-2222-4333-8444-555555555555_Name (Highly Confidential)\n/MSIP_Label_11111111-2222-4333-8444-555555555555_Enabled true\n")
	pdfLabels := ParseLabels(pdf)
	if len(pdfLabels) != 1 || pdfLabels[0].Name != "Highly Confidential" {
		t.Fatalf("pdf %+v", pdfLabels)
	}
}

func jsons(found []Finding) []string {
	out := make([]string, 0, len(found))
	for _, item := range found {
		out = append(out, item.JSON())
	}
	return out
}

func writeZip(t *testing.T, path string, files map[string]string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	zw := zip.NewWriter(file)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLabelMatchPrefersGUIDThenFallsBackToName(t *testing.T) {
	label := Label{GUID: "11111111-2222-4333-8444-555555555555", Name: "Confidential", Enabled: true}
	if !labelMatches(Rule{LabelGUID: "11111111-2222-4333-8444-555555555555"}, label) {
		t.Fatal("GUID match failed")
	}
	if !labelMatches(Rule{LabelGUID: "AAAAAAAA-1111-4333-8444-555555555555"}, Label{GUID: "aaaaaaaa-1111-4333-8444-555555555555", Name: "Confidential", Enabled: true}) {
		t.Fatal("GUID match should be case-insensitive")
	}
	if !labelMatches(Rule{LabelGUID: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE", LabelName: "confidential"}, label) {
		t.Fatal("name fallback failed when GUID did not match")
	}
	if labelMatches(Rule{LabelGUID: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"}, label) {
		t.Fatal("unrelated GUID matched")
	}
	if !labelMatches(Rule{LabelName: "CONFIDENTIAL"}, label) {
		t.Fatal("name-only match failed")
	}
	if labelMatches(Rule{LabelName: "Public"}, label) {
		t.Fatal("wrong name matched")
	}
}

func TestEncryptedContainersAreAuditedOrBlockedWithoutDecrypting(t *testing.T) {
	dir := t.TempDir()
	pdf := filepath.Join(dir, "secret.pdf")
	if err := os.WriteFile(pdf, []byte("%PDF-1.4\n/Encrypt 4 0 R\ntrailer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	office := filepath.Join(dir, "secret.docx")
	ole := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, []byte("EncryptedPackage")...)
	if err := os.WriteFile(office, ole, 0o600); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "note.docx")
	writeZip(t, plain, map[string]string{
		"docProps/custom.xml": `<property name="MSIP_Label_11111111-2222-4333-8444-555555555555_Name"><vt:lpwstr>Confidential</vt:lpwstr></property>`,
		"word/document.xml":   `<w:t>hello</w:t>`,
	})
	audit := []Rule{{Kind: "encrypted-container", Enabled: true, Action: "audit", Name: "Encrypted container"}}
	found, err := InspectPath(pdf, audit)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Detector != "encrypted-container" || found[0].Action != "audit" {
		t.Fatalf("pdf encrypted %+v", found)
	}
	if strings.Contains(found[0].JSON(), "EncryptedPackage") {
		t.Fatal("encrypted body leaked")
	}
	blocked, err := InspectPath(office, []Rule{{Kind: "encrypted-container", Enabled: true, Action: "block", Name: "Encrypted container"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(blocked) != 1 || blocked[0].Action != "block" {
		t.Fatalf("office encrypted %+v", blocked)
	}
	labeled, err := InspectPath(plain, []Rule{
		{Kind: "purview-label", Enabled: true, Action: "block", LabelGUID: "11111111-2222-4333-8444-555555555555", LabelName: "Confidential", Name: "Confidential"},
		{Kind: "encrypted-container", Enabled: true, Action: "block", Name: "Encrypted container"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(labeled) != 1 || labeled[0].Detector != "purview-label" {
		t.Fatalf("unencrypted labeled office %+v", labeled)
	}
}

func TestUnencryptedLegacyDocStillRunsLabelAndCardRules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy.doc")
	body := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, []byte(
		"WordDocument\nMSIP_Label_11111111-2222-4333-8444-555555555555_Name (Confidential)\nMSIP_Label_11111111-2222-4333-8444-555555555555_Enabled true\ncard 4111-1111-1111-1111\n",
	)...)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := InspectPath(path, []Rule{
		{Kind: "encrypted-container", Enabled: true, Action: "audit", Name: "Encrypted container"},
		{Kind: "purview-label", Enabled: true, Action: "block", LabelGUID: "11111111-2222-4333-8444-555555555555", LabelName: "Confidential", Name: "Confidential"},
		{Kind: "credit-card", Enabled: true, Action: "block", Name: "Credit card"},
	})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, item := range found {
		kinds[item.Detector] = true
	}
	if kinds["encrypted-container"] {
		t.Fatalf("unencrypted legacy doc flagged as encrypted: %+v", found)
	}
	if !kinds["purview-label"] || !kinds["credit-card"] {
		t.Fatalf("audit encryption path skipped DLP: %+v", found)
	}
}

func TestPDFProseEncryptIsNotAnEncryptedContainer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.pdf")
	raw := []byte("%PDF-1.4\n1 0 obj\n<< /Type /Page >>\nstream\n(/Encrypt is discussed here)\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := InspectPath(path, []Rule{{Kind: "encrypted-container", Enabled: true, Action: "audit", Name: "Encrypted container"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 0 {
		t.Fatalf("prose /Encrypt flagged as encrypted: %+v", found)
	}
}

func TestEncryptedAuditDoesNotSkipOtherDLP(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.pdf")
	raw := []byte("%PDF-1.4\ntrailer\n<< /Root 1 0 R /Encrypt 4 0 R >>\n(/card 4111-1111-1111-1111)\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := InspectPath(path, []Rule{
		{Kind: "encrypted-container", Enabled: true, Action: "audit", Name: "Encrypted container"},
		{Kind: "credit-card", Enabled: true, Action: "block", Name: "Credit card"},
	})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]Finding{}
	for _, item := range found {
		kinds[item.Detector] = item
	}
	if kinds["encrypted-container"].Action != "audit" {
		t.Fatalf("missing encrypted audit %+v", found)
	}
	if kinds["credit-card"].Action != "block" {
		t.Fatalf("encrypted audit skipped card rule %+v", found)
	}
}

func TestLuhnRejectsRepeats(t *testing.T) {
	if luhn("0000000000000000") {
		t.Fatal("zeros passed")
	}
	if !luhn("4111111111111111") {
		t.Fatal("test number failed luhn")
	}
	if countCards("order 4111111111111111") != 0 {
		t.Fatal("plain number without context counted")
	}
	if countCards("card 4111111111111111") != 1 {
		t.Fatal("context card missed")
	}
	if countSSN("000-12-3456 666-12-3456 123-45-6789") != 1 {
		t.Fatal("ssn filter")
	}
}
