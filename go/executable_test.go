package glovebox

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests need the real executable: SAML_GLOVEBOX is its path. SAML_GLOVEBOX_SANDBOX is the
// value of its option --sandbox, and "syscalls" is for a kernel with no Landlock.

// host has the folders and the files of a publisher.
type host struct {
	t           *testing.T
	dir         string
	certificate []byte
	log         *lockedBuffer
}

func newHost(t *testing.T) *host {
	t.Helper()
	if os.Getenv("SAML_GLOVEBOX") == "" {
		t.Skip("SAML_GLOVEBOX is not set")
	}
	h := &host{t: t, dir: t.TempDir(), log: &lockedBuffer{}}
	for _, name := range []string{"input", "store", "certificates", "metadata"} {
		if err := os.Mkdir(h.path(name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	h.certificate, err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	h.write("publisher.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.certificate})
	h.write("publisher.crt", certificate)
	h.write("certificates/pinned.pem", certificate)
	return h
}

func (h *host) path(name string) string { return filepath.Join(h.dir, name) }

func (h *host) write(name string, data []byte) {
	h.t.Helper()
	if err := os.WriteFile(h.path(name), data, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// pool starts a pool of a mode.
func (h *host) pool(processes, calls int, mode Mode, options ...string) *Pool {
	h.t.Helper()
	sandbox := os.Getenv("SAML_GLOVEBOX_SANDBOX")
	if sandbox == "" {
		sandbox = "full"
	}
	args := append([]string{os.Getenv("SAML_GLOVEBOX"), string(mode), "jsonrpc", "--sandbox", sandbox}, options...)
	pool, err := NewPool(PoolConfig{
		Command:   Command{Args: args, Logger: slog.New(slog.NewTextHandler(h.log, nil))},
		Processes: processes, Wait: 30 * time.Second, Timeout: 30 * time.Second, MaxCalls: calls,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { pool.Shutdown(context.Background()) })
	return pool
}

func (h *host) feedPool(sources ...FeedSource) *Pool {
	h.t.Helper()
	type pin struct {
		SHA256 string `json:"sha256"`
		Path   string `json:"path"`
	}
	settings := make(map[string]any)
	for _, source := range sources {
		entry := map[string]any{"mode": source.Trust.Mode, "require_valid_until": source.Trust.RequireValidUntil}
		if source.Trust.Mode == TrustSignature {
			entry["certificates"] = []pin{{source.Trust.CertificateSHA256[0], "pinned.pem"}}
		}
		settings[source.URL] = entry
	}
	text, err := json.Marshal(map[string]any{"mode": "feed", "feed": map[string]any{"sources": settings}})
	if err != nil {
		h.t.Fatal(err)
	}
	h.write("feed.json", text)
	return h.pool(2, 1, ModeFeed, "--settings", h.path("feed.json"), "--feed-input-dir", h.path("input"),
		"--store-dir", h.path("store"), "--feed-certificates-dir", h.path("certificates"))
}

const roleXML = `<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
	`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate>` +
	`</ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService ` +
	`Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/>` +
	`</md:IDPSSODescriptor>`

// feed is a feed with count identity providers, and one entity with no role.
func (h *host) feed(count int) []byte {
	var text strings.Builder
	text.WriteString(`<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ` +
		`xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:mdrpi="urn:oasis:names:tc:SAML:metadata:rpi" ` +
		`xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui" validUntil="` + utcText(time.Now().Add(48*time.Hour)) + `">` +
		`<md:Extensions><mdrpi:PublicationInfo publisher="https://feed.example.org/"/></md:Extensions>`)
	role := fmt.Sprintf(roleXML, base64.StdEncoding.EncodeToString(h.certificate))
	logo := `<md:Extensions><mdui:UIInfo><mdui:Logo height="16" width="16">https://idp.example.org/logo.png` +
		`</mdui:Logo></mdui:UIInfo></md:Extensions>`
	role = strings.Replace(role, `<md:KeyDescriptor`, logo+`<md:KeyDescriptor`, 1)
	for i := range count {
		fmt.Fprintf(&text, `<md:EntityDescriptor entityID="https://idp%d.example.org/">%s</md:EntityDescriptor>`, i, role)
	}
	text.WriteString(`<md:EntityDescriptor entityID="https://none.example.org/"><md:AttributeAuthorityDescriptor ` +
		`protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:AttributeService ` +
		`Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://none.example.org/"/>` +
		`</md:AttributeAuthorityDescriptor></md:EntityDescriptor></md:EntitiesDescriptor>`)
	return []byte(text.String())
}

// decode decodes a file of the store. The file and the type must have the same members, because no
// schema describes the files.
func decode[T any](t *testing.T, name string, data []byte) T {
	t.Helper()
	var value T
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	for member := range members(reflect.TypeFor[T]()) {
		if _, ok := object[member]; !ok {
			t.Errorf("%s has no member %s", name, member)
		}
	}
	return value
}

func read(t *testing.T, elements ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(elements...))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func decodeLines[T any](t *testing.T, name string, data []byte) []T {
	t.Helper()
	var values []T
	for line := range bytes.Lines(data) {
		values = append(values, decode[T](t, name, line))
	}
	return values
}

func TestExecutablePublication(t *testing.T) {
	h := newHost(t)
	const entities = 40
	configured := FeedSource{"https://feed.example.org/feed.xml", Trust{Mode: TrustConfigured, RequireValidUntil: true}}
	signed := FeedSource{"https://signed.example.org/feed.xml",
		Trust{TrustSignature, []string{digest(h.certificate)}, true}}
	h.write("input/feed.xml", h.feed(entities))
	feeds := h.feedPool(configured, signed)

	info, err := Describe(t.Context(), feeds)
	if err != nil {
		t.Fatalf("%v\n%s", err, h.log)
	}
	if info.Mode != ModeFeed || len(info.Feed.Sources) != 2 || info.Feed.Sources[1].Certificates[0].NotAfter.IsZero() ||
		info.Feed.Sources[1].CertificateSHA256[0] != digest(h.certificate) || !info.Sandbox.SystemCalls {
		t.Errorf("%+v", info)
	}

	verified, err := FeedVerify(t.Context(), feeds, configured, "feed.xml")
	if err != nil {
		t.Fatalf("%v\n%s", err, h.log)
	}
	bundle := filepath.Join(h.path("store"), "feeds", verified.BodySHA256, configured.VerifyKey())
	if bundle != filepath.Join(h.path("store"), verified.Out) || verified.DescriptorCount != entities ||
		verified.SkippedCount != 1 || verified.FeedValidUntil == nil {
		t.Errorf("%+v", verified)
	}
	file := decode[Verified](t, "verified.json", read(t, bundle, "verified.json"))
	if !reflect.DeepEqual(file.Trust, Trust{TrustConfigured, []string{}, true}) || file.Descriptors != entities ||
		!maps.Equal(file.Skipped, map[string]int{SkippedNoRole: 1}) || file.Publication.Publisher != "https://feed.example.org/" {
		t.Errorf("%+v", file)
	}
	text := read(t, bundle, "descriptors.jsonl")
	if digest(text) != file.DescriptorsSHA256 {
		t.Error("descriptors.jsonl is not the file of verified.json")
	}
	descriptors := decodeLines[DescriptorLine](t, "descriptors.jsonl", text)
	if !slices.Equal(descriptors[0].Roles, []string{"idp"}) || len(descriptors[0].Logos) != 1 || descriptors[0].ValidUntil == nil {
		t.Errorf("%+v", descriptors[0])
	}
	skipped := decodeLines[SkippedLine](t, "skipped.jsonl", read(t, bundle, "skipped.jsonl"))
	if len(skipped) != 1 || skipped[0].Reason != SkippedNoRole || *skipped[0].EntityID != "https://none.example.org/" {
		t.Errorf("%+v", skipped)
	}

	// The workers sign the descriptors of the feed.
	publisher := h.pool(4, 1000, ModePublish, "--publisher-key", h.path("publisher.key"),
		"--publisher-certificate", h.path("publisher.crt"), "--store-dir", h.path("store"),
		"--publish-max-validity-seconds", "86400", "--mdrpi-publisher", "https://mdq.example.org/")
	if info, err = Describe(t.Context(), publisher); err != nil {
		t.Fatalf("%v\n%s", err, h.log)
	}
	if info.Publish.MaxValiditySeconds != 86400 || info.Publish.Publisher.SHA256 != digest(h.certificate) ||
		info.Publish.MDRPIPublisher != "https://mdq.example.org/" {
		t.Errorf("%+v", info.Publish)
	}
	now := time.Now()
	params := func(line DescriptorLine) DescriptorSignParams {
		return DescriptorSignParams{verified.BodySHA256, verified.VerifyKey, line.SHA256, now, &Release{"release-1", now}}
	}
	results := make([]DescriptorSignResult, len(descriptors))
	var group sync.WaitGroup
	for worker := range 4 {
		group.Go(func() {
			for i := worker; i < len(descriptors); i += 4 {
				result, err := DescriptorSign(t.Context(), publisher, params(descriptors[i]))
				if err != nil {
					t.Error(err)
				}
				results[i] = result
			}
		})
	}
	group.Wait()
	if t.Failed() {
		t.Fatalf("%s", h.log)
	}
	first := results[0]
	signedXML := read(t, h.path("store"), first.Out, "signed.xml")
	text = read(t, h.path("store"), first.Out, "result.json")
	result := decode[SignedResult](t, "result.json", text)
	if digest(signedXML) != result.SignedSHA256 || digest(text) != first.ResultSHA256 ||
		!result.ValidUntil.Equal(first.ValidUntil) || result.CertificateNotAfter.IsZero() ||
		!strings.Contains(string(result.Facts), `"entity_id"`) {
		t.Errorf("%+v", result)
	}

	// A refusal leaves the process in the pool.
	missing := params(DescriptorLine{SHA256: strings.Repeat("0", 64)})
	_, err = DescriptorSign(t.Context(), publisher, missing)
	if refusal, ok := errors.AsType[*RPCError](err); !ok || refusal.Data != (ErrorData{"invalid_params", "missing"}) {
		t.Errorf("error %v", err)
	}

	// The signed descriptor is a feed for a source with the certificate of the publisher.
	h.write("input/signed.xml", signedXML)
	if _, err := FeedVerify(t.Context(), feeds, signed, "signed.xml"); err != nil {
		t.Error(err)
	}
	_, err = FeedVerify(t.Context(), feeds, signed, "feed.xml")
	if refusal, ok := errors.AsType[*RPCError](err); !ok || refusal.Data.Reason != "signature" {
		t.Errorf("error %v", err)
	}
	// The host and the process have a different trust.
	other := configured
	other.Trust.RequireValidUntil = false
	_, err = FeedVerify(t.Context(), feeds, other, "feed.xml")
	if _, ok := errors.AsType[*VerifyKeyError](err); !ok {
		t.Errorf("error %v", err)
	}
	if log := h.log.String(); strings.Contains(log, "failed with no request") {
		t.Errorf("a process did not stop with status 0:\n%s", log)
	}
}

// TestExecutableVerifyKey has URLs with characters that JSON encoders write in different ways.
func TestExecutableVerifyKey(t *testing.T) {
	h := newHost(t)
	h.write("input/feed.xml", h.feed(1))
	var sources []FeedSource
	for _, end := range []string{"é", "日本", "\U0001F600", `"q"`, `a\b`, "<&>'", "\u2028\u2029", "%20?a=b#c", "\ufeff"} {
		sources = append(sources, FeedSource{"https://feed.example.org/" + end, Trust{Mode: TrustConfigured}})
	}
	pool := h.feedPool(sources...)
	for _, source := range sources {
		if _, err := FeedVerify(t.Context(), pool, source, "feed.xml"); err != nil {
			t.Errorf("%q: %v", source.URL, err)
		}
	}
	if t.Failed() {
		t.Logf("%s", h.log)
	}
}

func TestExecutableThatDoesNotStart(t *testing.T) {
	h := newHost(t)
	_, err := Describe(t.Context(), h.pool(1, 1, ModePeers, "--metadata-dir", h.path("metadata")))
	failure, ok := errors.AsType[*ProcessError](err)
	exit, stopped := errors.AsType[*exec.ExitError](err)
	if !ok || !stopped || exit.ExitCode() != 2 || failure.Stderr == "" {
		t.Errorf("error %#v", err)
	}
	info, err := Describe(t.Context(), h.pool(1, 1, ModePeers, "--metadata-dir", h.path("metadata"), "--metadata-trust", "source"))
	if err != nil || info.Mode != ModePeers {
		t.Errorf("%+v %v", info, err)
	}
}
