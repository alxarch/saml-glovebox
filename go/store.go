package glovebox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// TrustMode is the trust decision of a feed source.
type TrustMode string

const (
	// TrustSignature needs a signature of a pinned certificate on the root of the feed.
	TrustSignature TrustMode = "signature"
	// TrustConfigured examines no signature: the operator vouches for the source.
	TrustConfigured TrustMode = "configured"
)

// Trust is the trust record of a feed source.
type Trust struct {
	Mode TrustMode `json:"mode"`
	// CertificateSHA256 has the SHA-256 of the DER bytes of each pinned certificate, as 64 lowercase
	// hexadecimal digits. It is empty for TrustConfigured.
	CertificateSHA256 []string `json:"certificate_sha256"`
	RequireValidUntil bool     `json:"require_valid_until"`
}

// FeedSource is a source of the setting feed.sources.
type FeedSource struct {
	// URL is the exact URL of the settings.
	URL   string
	Trust Trust
}

// verifyRulesVersion is the version of the rules of feed.verify that this package knows
// (SPECIFICATION.md, section 13.5.1).
const verifyRulesVersion = 3

// VerifyKey is the verify key of each body of the source. The bundle of a body is the directory
// feeds/<body_sha256>/<verify_key> of the store.
func (s FeedSource) VerifyKey() string {
	certificates := slices.Sorted(slices.Values(s.Trust.CertificateSHA256))
	for i, certificate := range certificates {
		certificates[i] = quote(certificate)
	}
	// The canonical JSON of the executable. encoding/json escapes some characters that it does not.
	canonical := fmt.Sprintf(
		`{"rules_version":%d,"trust":{"certificate_sha256":[%s],"mode":%s,"require_valid_until":%t},"url":%s}`,
		verifyRulesVersion, strings.Join(certificates, ","), quote(string(s.Trust.Mode)),
		s.Trust.RequireValidUntil, quote(s.URL))
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// quote writes a JSON text with no control character, which the executable refuses in a URL.
func quote(text string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `"`
}

// VerifyKeyError is the error of FeedVerify for a verify key that is not that of the source.
type VerifyKeyError struct {
	URL string
	// Expected is the key that this package calculated, and Actual is that of the process.
	Expected, Actual string
}

func (e *VerifyKeyError) Error() string {
	return fmt.Sprintf("the verify key of %s is %s and not %s: the executable has another version of the "+
		"rules of feed.verify, or its settings give the source a different trust", e.URL, e.Actual, e.Expected)
}

// Verified is verified.json of a feed bundle.
type Verified struct {
	Version    int    `json:"version"`
	URL        string `json:"url"`
	BodySHA256 string `json:"body_sha256"`
	Trust      Trust  `json:"trust"`
	// FeedValidUntil is the validUntil of the root of the feed, or nil.
	FeedValidUntil *time.Time `json:"feed_valid_until"`
	// Publication is the mdrpi:PublicationInfo of the root of the feed, or nil.
	Publication *PublicationInfo `json:"publication"`
	// Skipped is the number of lines of skipped.jsonl for each reason.
	Skipped           map[string]int `json:"skipped"`
	SkippedSHA256     string         `json:"skipped_sha256"`
	Descriptors       int            `json:"descriptors"`
	DescriptorsSHA256 string         `json:"descriptors_sha256"`
}

// PublicationInfo is an mdrpi:PublicationInfo. Its values are text of the feed.
type PublicationInfo struct {
	Publisher       string  `json:"publisher"`
	CreationInstant *string `json:"creation_instant"`
	PublicationID   *string `json:"publication_id"`
}

// DescriptorLine is a line of descriptors.jsonl of a feed bundle.
type DescriptorLine struct {
	EntityID string `json:"entity_id"`
	// SHA256 is the name of the descriptor: descriptors/<sha256>.xml and .json in the bundle.
	SHA256     string     `json:"sha256"`
	ValidUntil *time.Time `json:"valid_until"`
	// Roles has "idp", "sp" or the two.
	Roles []string `json:"roles"`
	Logos []Logo   `json:"logos"`
}

// Logo is a logo of a descriptor.
type Logo struct {
	// Path is the name of the published logo below the assets base URL.
	Path string `json:"path"`
	// Text is the text of the mdui:Logo in the feed: a URL or a data URL.
	Text string `json:"text"`
}

// SkippedNoRole is the reason of a SkippedLine that is no fault: the descriptor has no SAML 2.0 role.
// Each other reason is a fault, and the host decides what it publishes for the entity.
const SkippedNoRole = "no_role"

// SkippedLine is a line of skipped.jsonl of a feed bundle: a descriptor that is not in the bundle.
type SkippedLine struct {
	// EntityID is nil if the descriptor has none, or one that is too long.
	EntityID *string `json:"entity_id"`
	// Reason is a stable word. Message is for the operator.
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// SignedResult is result.json of a signature bundle.
type SignedResult struct {
	SignedSHA256        string    `json:"signed_sha256"`
	ValidUntil          time.Time `json:"valid_until"`
	CertificateSHA256   string    `json:"certificate_sha256"`
	CertificateNotAfter time.Time `json:"certificate_not_after"`
	// RemovedPublication is the mdrpi:PublicationInfo of the feed, or nil.
	RemovedPublication *PublicationInfo `json:"removed_publication"`
	// Facts has the form of entity.schema.json.
	Facts json.RawMessage `json:"facts"`
	Logos []Logo          `json:"logos"`
}
