package glovebox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// schema is a part of openrpc.json.
type schema struct {
	Ref        string            `json:"$ref"`
	Type       string            `json:"type"`
	Properties map[string]schema `json:"properties"`
	Required   []string          `json:"required"`
	Items      *schema           `json:"items"`
	AllOf      []schema          `json:"allOf"`
	OneOf      []schema          `json:"oneOf"`
	Closed     any               `json:"additionalProperties"`
}

type openRPC struct {
	Methods []struct {
		Name   string `json:"name"`
		Params []struct {
			Name     string `json:"name"`
			Required bool   `json:"required"`
			Schema   schema `json:"schema"`
		} `json:"params"`
		Result struct {
			Schema schema `json:"schema"`
		} `json:"result"`
		Examples []struct {
			Result struct {
				Value json.RawMessage `json:"value"`
			} `json:"result"`
		} `json:"examples"`
	} `json:"methods"`
	Components struct {
		Schemas map[string]schema `json:"schemas"`
	} `json:"components"`
}

// readOpenRPC reads the interface of the repository. The module itself does not have the file.
func readOpenRPC(t *testing.T) *openRPC {
	t.Helper()
	data, err := os.ReadFile("../../openrpc.json")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("no openrpc.json: the module is not in its repository")
	}
	if err != nil {
		t.Fatal(err)
	}
	var document openRPC
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	return &document
}

func (d *openRPC) resolve(s schema) schema {
	for {
		switch {
		case s.Ref != "":
			s = d.Components.Schemas[strings.TrimPrefix(s.Ref, "#/components/schemas/")]
		case len(s.AllOf) == 1:
			s = s.AllOf[0]
		default:
			return s
		}
	}
}

// members gives the JSON members of the structs, also those of embedded structs.
func members(types ...reflect.Type) map[string]reflect.StructField {
	found := make(map[string]reflect.StructField)
	for _, structure := range types {
		for _, field := range reflect.VisibleFields(structure) {
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name != "" && name != "-" {
				found[name] = field
			}
		}
	}
	return found
}

// compare compares the members of an object with the fields of the structs.
func (d *openRPC) compare(t *testing.T, path string, object schema, types ...reflect.Type) {
	t.Helper()
	object = d.resolve(object)
	fields := members(types...)
	for name := range fields {
		if _, ok := object.Properties[name]; !ok {
			t.Errorf("%s: the schema has no member %s", path, name)
		}
	}
	for name, member := range object.Properties {
		field, ok := fields[name]
		if !ok {
			t.Errorf("%s: the type has no member %s", path, name)
			continue
		}
		d.compareType(t, path+"."+name, member, field.Type, slices.Contains(object.Required, name))
	}
}

func (d *openRPC) compareType(t *testing.T, path string, member schema, field reflect.Type, required bool) {
	t.Helper()
	member = d.resolve(member)
	nullable := false
	if len(member.OneOf) == 2 && member.OneOf[1].Type == "null" {
		member, nullable = d.resolve(member.OneOf[0]), true
	}
	pointer := field.Kind() == reflect.Pointer
	if nullable && !pointer {
		t.Errorf("%s: a value that can be null is not a pointer", path)
	}
	if pointer && !nullable && required {
		t.Errorf("%s: a necessary value is a pointer", path)
	}
	if pointer {
		field = field.Elem()
	}
	kinds := map[string][]reflect.Kind{
		"string": {reflect.String}, "integer": {reflect.Int, reflect.Int64}, "boolean": {reflect.Bool},
		"array": {reflect.Slice}, "object": {reflect.Struct, reflect.Map},
	}
	isTime := field == reflect.TypeFor[time.Time]() && member.Type == "string"
	if !isTime && !slices.Contains(kinds[member.Type], field.Kind()) {
		t.Errorf("%s: %s is not %s", path, field, member.Type)
		return
	}
	switch {
	case member.Type == "array":
		d.compareType(t, path+"[]", *member.Items, field.Elem(), true)
	case field.Kind() == reflect.Struct && !isTime:
		d.compare(t, path, member, field)
	}
}

func TestTypesAgreeWithTheSchema(t *testing.T) {
	document := readOpenRPC(t)
	params := map[string]reflect.Type{
		"feed.verify":     reflect.TypeFor[feedVerifyParams](),
		"descriptor.sign": reflect.TypeFor[descriptorSignParams](),
	}
	results := map[string]reflect.Type{
		"feed.verify":     reflect.TypeFor[FeedVerifyResult](),
		"descriptor.sign": reflect.TypeFor[DescriptorSignResult](),
	}
	compared := 0
	for _, method := range document.Methods {
		if params[method.Name] == nil {
			continue
		}
		compared++
		object := schema{Properties: make(map[string]schema)}
		for _, param := range method.Params {
			object.Properties[param.Name] = param.Schema
			if param.Required {
				object.Required = append(object.Required, param.Name)
			}
			_, options, _ := strings.Cut(members(params[method.Name])[param.Name].Tag.Get("json"), ",")
			if (options == "omitempty") == param.Required {
				t.Errorf("%s.%s: necessary is %t", method.Name, param.Name, param.Required)
			}
		}
		document.compare(t, method.Name+" params", object, params[method.Name])
		document.compare(t, method.Name, method.Result.Schema, results[method.Name])
	}
	if compared != 2 {
		t.Errorf("%d methods", compared)
	}
	info := reflect.TypeFor[ProcessInfo]()
	document.compare(t, "feed", document.Components.Schemas["ProcessInfoFeed"], info, reflect.TypeFor[FeedInfo]())
	document.compare(t, "publish", document.Components.Schemas["ProcessInfoPublish"], info, reflect.TypeFor[PublishInfo]())
	// The common members are in the other modes too.
	for _, name := range []string{"ProcessInfoSp", "ProcessInfoIdp", "ProcessInfoPeers"} {
		for member := range members(info) {
			if _, ok := document.Components.Schemas[name].Properties[member]; !ok {
				t.Errorf("%s has no member %s", name, member)
			}
		}
	}
}

// answer is a Caller that gives one result, and keeps the parameters.
type answer struct {
	result string
	params string
}

func (a *answer) Call(_ context.Context, _ string, params, result any) error {
	text, err := json.Marshal(params)
	if err != nil {
		return err
	}
	a.params = string(text)
	return json.Unmarshal([]byte(a.result), result)
}

func TestDescribe(t *testing.T) {
	for _, method := range readOpenRPC(t).Methods {
		if method.Name != "process.describe" {
			continue
		}
		for _, example := range method.Examples {
			info, err := Describe(t.Context(), &answer{result: string(example.Result.Value)})
			if err != nil {
				t.Fatal(err)
			}
			if info.Version == "" || info.Limits["request_bytes"] == 0 || !slices.Contains(info.Methods, "process.describe") ||
				!strings.Contains(string(info.Raw), `"limits"`) {
				t.Errorf("%+v", info)
			}
			if (info.Feed != nil) != (info.Mode == ModeFeed) || (info.Publish != nil) != (info.Mode == ModePublish) {
				t.Errorf("the mode %s: %+v", info.Mode, info)
			}
		}
	}
	_, err := Describe(t.Context(), &answer{result: `{"interface":"2","limits":"another form"}`})
	if mismatch, ok := errors.AsType[*InterfaceError](err); !ok || mismatch.Interface != "2" {
		t.Errorf("error %v", err)
	}
}

func TestDescriptorSignParams(t *testing.T) {
	moment := time.Date(2026, 12, 9, 14, 0, 0, 5000, time.FixedZone("", 2*3600))
	caller := &answer{result: "{}"}
	params := DescriptorSignParams{BodySHA256: "a", VerifyKey: "b", DescriptorSHA256: "c", Now: moment}
	for _, test := range []struct {
		release *Release
		want    string
	}{
		{nil, `{"version":1,"body_sha256":"a","verify_key":"b","descriptor_sha256":"c","now":"2026-12-09T12:00:00Z"}`},
		{&Release{"r", moment}, `{"version":1,"body_sha256":"a","verify_key":"b","descriptor_sha256":"c",` +
			`"now":"2026-12-09T12:00:00Z","publication_id":"r","creation_instant":"2026-12-09T12:00:00Z"}`},
	} {
		params.Release = test.release
		if _, err := DescriptorSign(t.Context(), caller, params); err != nil || caller.params != test.want {
			t.Errorf("%v\n%s\n%s", err, caller.params, test.want)
		}
	}
}

func TestFeedVerifyComparesTheVerifyKey(t *testing.T) {
	source := FeedSource{URL: "https://feed.example.org/feed.xml", Trust: Trust{Mode: TrustConfigured}}
	caller := &answer{result: `{"verify_key":"` + source.VerifyKey() + `"}`}
	if _, err := FeedVerify(t.Context(), caller, source, "a.xml"); err != nil {
		t.Error(err)
	}
	source.Trust.RequireValidUntil = true
	_, err := FeedVerify(t.Context(), caller, source, "a.xml")
	if mismatch, ok := errors.AsType[*VerifyKeyError](err); !ok || mismatch.Expected != source.VerifyKey() {
		t.Errorf("error %v", err)
	}
}

func TestVerifyKey(t *testing.T) {
	b, a := strings.Repeat("b", 64), strings.Repeat("a", 64)
	source := FeedSource{"https://feed.example.org/feed.xml", Trust{TrustSignature, []string{b, a}, true}}
	// The SHA-256 of the canonical JSON, with the certificates in order.
	const want = "4f3acb61ceac06d311bca3f206d5056900d9ad8bf643941c23e2b4dd90277d96"
	if key := source.VerifyKey(); key != want {
		t.Errorf("key %s", key)
	}
	if source.Trust.CertificateSHA256[0] != b {
		t.Error("the certificates of the caller are in another order")
	}
}
