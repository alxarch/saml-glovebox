package glovebox

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Interface is the version of the JSON-RPC interface that this package knows.
const Interface = "1"

// InterfaceError is the error of Describe for an executable with another interface.
type InterfaceError struct {
	// Interface is the interface of the executable.
	Interface string
}

func (e *InterfaceError) Error() string {
	return fmt.Sprintf("saml-glovebox has the interface %q, and this package knows %q", e.Interface, Interface)
}

// Mode is the role mode of a process.
type Mode string

const (
	ModeSP      Mode = "sp"
	ModeIDP     Mode = "idp"
	ModePeers   Mode = "peers"
	ModeFeed    Mode = "feed"
	ModePublish Mode = "publish"
)

// ProcessInfo is the result of process.describe.
type ProcessInfo struct {
	Name string `json:"name"`
	// Version is the version of the executable.
	Version   string            `json:"version"`
	Interface string            `json:"interface"`
	Libraries map[string]string `json:"libraries"`
	Mode      Mode              `json:"mode"`
	// Limits has the effective limits by the names of the settings.
	Limits map[string]int64 `json:"limits"`
	// SettingsSHA256 is the SHA-256 of the settings file, or empty with no settings file.
	SettingsSHA256 string  `json:"settings_sha256"`
	Sandbox        Sandbox `json:"sandbox"`
	// Methods has the methods that the process permits.
	Methods []string `json:"methods"`

	// Feed is the context of the mode feed, and nil in the other modes.
	Feed *FeedInfo `json:"-"`
	// Publish is the context of the mode publish, and nil in the other modes.
	Publish *PublishInfo `json:"-"`
	// Raw is the whole result. It has the context of the modes sp, idp and peers.
	Raw json.RawMessage `json:"-"`
}

// Sandbox has the restrictions that a process put on itself (the option --sandbox).
type Sandbox struct {
	SystemCalls bool `json:"system_calls"`
	Files       bool `json:"files"`
}

// FeedInfo is the context of the mode feed.
type FeedInfo struct {
	Sources  []FeedSourceInfo `json:"sources"`
	InputDir string           `json:"input_dir"`
	StoreDir string           `json:"store_dir"`
}

// FeedSourceInfo is one source of the setting feed.sources.
type FeedSourceInfo struct {
	URL string `json:"url"`
	Trust
	// Certificates has the pinned certificates in the order of CertificateSHA256.
	Certificates []PinnedCertificate `json:"certificates"`
}

// PinnedCertificate is a certificate of a feed source. The process does not examine NotAfter: the
// host can alert on it.
type PinnedCertificate struct {
	SHA256   string    `json:"sha256"`
	NotAfter time.Time `json:"not_after"`
}

// PublishInfo is the context of the mode publish.
type PublishInfo struct {
	Publisher KeyCertificate `json:"publisher"`
	StoreDir  string         `json:"store_dir"`
	// MDRPIPublisher is the setting mdrpi.publisher. If it is not empty, descriptor.sign needs a
	// Release.
	MDRPIPublisher string `json:"mdrpi_publisher"`
	// AssetsBaseURL is the setting assets_base_url, or empty.
	AssetsBaseURL      string `json:"assets_base_url"`
	MaxValiditySeconds int64  `json:"max_validity_seconds"`
}

// KeyCertificate is a certificate of an entity.
type KeyCertificate struct {
	SHA256 string `json:"sha256"`
	// Certificate is the DER bytes as base64 text.
	Certificate string     `json:"certificate"`
	NotAfter    *time.Time `json:"not_after"`
	// HasKey is true if the process has the private key.
	HasKey bool `json:"has_key"`
}

// Describe calls process.describe. The error is an *InterfaceError if this package does not know the
// interface of the executable. Call it at the start of the host: it also shows a wrong command line
// or a key that is missing.
func Describe(ctx context.Context, caller Caller) (ProcessInfo, error) {
	var raw json.RawMessage
	if err := caller.Call(ctx, "process.describe", nil, &raw); err != nil {
		return ProcessInfo{}, err
	}
	// The interface is before all other members: the others can have another form.
	var version struct {
		Interface string `json:"interface"`
	}
	if err := json.Unmarshal(raw, &version); err != nil {
		return ProcessInfo{}, fmt.Errorf("the result of process.describe: %w", err)
	}
	if version.Interface != Interface {
		return ProcessInfo{}, &InterfaceError{version.Interface}
	}
	info := ProcessInfo{Raw: raw}
	err := json.Unmarshal(raw, &info)
	if err == nil {
		switch info.Mode {
		case ModeFeed:
			err = json.Unmarshal(raw, &info.Feed)
		case ModePublish:
			err = json.Unmarshal(raw, &info.Publish)
		}
	}
	if err != nil {
		return ProcessInfo{}, fmt.Errorf("the result of process.describe: %w", err)
	}
	return info, nil
}

// feedVerifyParams has the parameters of feed.verify.
type feedVerifyParams struct {
	Version int    `json:"version"`
	URL     string `json:"url"`
	Input   string `json:"input"`
}

// FeedVerifyResult is the result of feed.verify.
type FeedVerifyResult struct {
	Version    int    `json:"version"`
	BodySHA256 string `json:"body_sha256"`
	VerifyKey  string `json:"verify_key"`
	// Out is the name of the bundle in the store.
	Out               string `json:"out"`
	DescriptorCount   int    `json:"descriptor_count"`
	DescriptorsSHA256 string `json:"descriptors_sha256"`
	// SkippedCount is the number of lines of skipped.jsonl.
	SkippedCount   int    `json:"skipped_count"`
	VerifiedSHA256 string `json:"verified_sha256"`
	// FeedValidUntil is the validUntil of the root of the feed, or nil. The host examines it.
	FeedValidUntil *time.Time `json:"feed_valid_until"`
}

// FeedVerify calls feed.verify for one body of source. input is the name of the body in the feed
// input folder of the process.
//
// The error is a *VerifyKeyError if the process gives the body a verify key that is not that of
// source. The store then has a bundle at the name of the other key.
func FeedVerify(ctx context.Context, caller Caller, source FeedSource, input string) (FeedVerifyResult, error) {
	var result FeedVerifyResult
	params := feedVerifyParams{Version: 1, URL: source.URL, Input: input}
	if err := caller.Call(ctx, "feed.verify", params, &result); err != nil {
		return FeedVerifyResult{}, err
	}
	if key := source.VerifyKey(); result.VerifyKey != key {
		return FeedVerifyResult{}, &VerifyKeyError{URL: source.URL, Expected: key, Actual: result.VerifyKey}
	}
	return result, nil
}

// DescriptorSignParams names one descriptor of the store, and gives the time of the run.
type DescriptorSignParams struct {
	// BodySHA256 and VerifyKey name the bundle: they are of a FeedVerifyResult.
	BodySHA256 string
	VerifyKey  string
	// DescriptorSHA256 is of a DescriptorLine of the bundle.
	DescriptorSHA256 string
	// Now is the time of the run, in whole seconds. The process reads no clock.
	Now time.Time
	// Release is necessary if the process has the setting mdrpi.publisher, and refused if not.
	Release *Release
}

// Release has the MDRPI values of a release.
type Release struct {
	PublicationID string
	// CreationInstant is in whole seconds.
	CreationInstant time.Time
}

// descriptorSignParams has the parameters of descriptor.sign.
type descriptorSignParams struct {
	Version          int    `json:"version"`
	BodySHA256       string `json:"body_sha256"`
	VerifyKey        string `json:"verify_key"`
	DescriptorSHA256 string `json:"descriptor_sha256"`
	Now              string `json:"now"`
	PublicationID    string `json:"publication_id,omitempty"`
	CreationInstant  string `json:"creation_instant,omitempty"`
}

// DescriptorSignResult is the result of descriptor.sign.
type DescriptorSignResult struct {
	Version           int    `json:"version"`
	DescriptorSHA256  string `json:"descriptor_sha256"`
	CertificateSHA256 string `json:"certificate_sha256"`
	SignInputsKey     string `json:"sign_inputs_key"`
	// Out is the name of the bundle in the store. It has signed.xml and result.json.
	Out          string    `json:"out"`
	SignedSHA256 string    `json:"signed_sha256"`
	ValidUntil   time.Time `json:"valid_until"`
	// ResultSHA256 is the SHA-256 of result.json.
	ResultSHA256 string `json:"result_sha256"`
}

// DescriptorSign calls descriptor.sign for one descriptor of the store.
func DescriptorSign(ctx context.Context, caller Caller, params DescriptorSignParams) (DescriptorSignResult, error) {
	request := descriptorSignParams{
		Version:          1,
		BodySHA256:       params.BodySHA256,
		VerifyKey:        params.VerifyKey,
		DescriptorSHA256: params.DescriptorSHA256,
		Now:              utcText(params.Now),
	}
	if params.Release != nil {
		request.PublicationID = params.Release.PublicationID
		request.CreationInstant = utcText(params.Release.CreationInstant)
	}
	var result DescriptorSignResult
	if err := caller.Call(ctx, "descriptor.sign", request, &result); err != nil {
		return DescriptorSignResult{}, err
	}
	return result, nil
}

// utcText is the form of a time in a request: UTC, with whole seconds.
func utcText(moment time.Time) string {
	return moment.UTC().Truncate(time.Second).Format(time.RFC3339)
}
