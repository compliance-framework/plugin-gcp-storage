package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"cloud.google.com/go/storage"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/compliance-framework/plugin-gcp-storage/internal"
	"github.com/hashicorp/go-hclog"
	"google.golang.org/protobuf/types/known/structpb"
)

// TestConfigureStoresPolicyData checks that Configure keeps the policy_data
// sent by the agent so it can be passed to the Rego policies at Eval time, and
// that a later Configure without policy_data clears it rather than leaving the
// previous run's values behind.
func TestConfigureStoresPolicyData(t *testing.T) {
	policyData, err := structpb.NewStruct(map[string]interface{}{
		"approved_values": []interface{}{"data_value"},
	})
	if err != nil {
		t.Fatalf("build policy data: %v", err)
	}

	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}
	// A project is required, otherwise Configure fails before it reaches the
	// policy data.
	config := map[string]string{"project_id": "project-a"}

	// First Configure: the policy data should be stored as a plain Go map.
	if _, err := plugin.Configure(&proto.ConfigureRequest{Config: config, PolicyData: policyData}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	values, ok := plugin.policyData["approved_values"].([]interface{})
	if !ok || len(values) != 1 || values[0] != "data_value" {
		t.Fatalf("unexpected policy data: %#v", plugin.policyData)
	}

	// Second Configure with no policy data: the stored data must be reset.
	if _, err := plugin.Configure(&proto.ConfigureRequest{Config: config}); err != nil {
		t.Fatalf("reconfigure: %v", err)
	}
	if plugin.policyData != nil {
		t.Fatalf("expected policy data to be cleared, got %#v", plugin.policyData)
	}
}

// TestConfigureFailsWithoutAProject checks that Configure returns an error when
// no GCP project is set in the config or in GOOGLE_CLOUD_PROJECT, so a
// misconfigured agent fails at startup instead of silently collecting nothing.
func TestConfigureFailsWithoutAProject(t *testing.T) {
	// Blank the env fallback so a project set on the developer's machine
	// can't make this test pass by accident.
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")

	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}
	if _, err := plugin.Configure(&proto.ConfigureRequest{}); err == nil {
		t.Fatal("Configure() error = nil, want an error when no project is configured")
	}
}

// TestSupportedPolicyBehaviors checks that "bucket" is the only policy
// behavior the plugin advertises, since buckets are the only resource it
// collects today.
func TestSupportedPolicyBehaviors(t *testing.T) {
	if got := supportedPolicyBehaviors(); !slices.Equal(got, []string{"bucket"}) {
		t.Fatalf("supportedPolicyBehaviors() = %v, want [bucket]", got)
	}
}

// TestDefaultPolicyBehaviorMatchesGCSBundles checks the default mapping from
// policy path to behavior. Matching is by substring, so both the published OCI
// bundle and a local checkout of plugin-gcp-storage-policies should be run
// against buckets, while a bundle for another plugin (here S3) must not be.
func TestDefaultPolicyBehaviorMatchesGCSBundles(t *testing.T) {
	request := (&proto.EvalRequest{PolicyPaths: []string{
		"ghcr.io/compliance-framework/plugin-gcp-storage-policies:v0.1.0", // published bundle
		"/home/me/plugin-gcp-storage-policies/dist/bundle.tar.gz",         // local build
		"ghcr.io/compliance-framework/plugin-aws-s3-policies:v0.1.4",      // another plugin's bundle
	}}).WithDefaultPolicyBehavior(map[string][]string{defaultPolicyBundle: {"bucket"}})

	got := buildPolicyPathsByBehavior(request)["bucket"]
	want := []string{
		"ghcr.io/compliance-framework/plugin-gcp-storage-policies:v0.1.0",
		"/home/me/plugin-gcp-storage-policies/dist/bundle.tar.gz",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("bucket policy paths = %v, want %v", got, want)
	}
}

// TestBuildRequiredDatasetsForBucketPolicies checks that having any "bucket"
// policy path marks the "buckets" dataset as required, which is what makes
// Eval go and list buckets.
func TestBuildRequiredDatasetsForBucketPolicies(t *testing.T) {
	required := buildRequiredDatasets(map[string][]string{
		"bucket": {"/tmp/bundle.tar.gz"},
	})
	if !required["buckets"] {
		t.Fatalf("buildRequiredDatasets() = %v, want buckets dataset to be required", required)
	}
}

// TestEvalSkipsCollectionWhenNoBucketPoliciesMatch checks that when none of
// the requested policy paths apply to buckets, Eval returns SUCCESS without
// creating a Cloud Storage client, so no GCP API calls are made for nothing.
func TestEvalSkipsCollectionWhenNoBucketPoliciesMatch(t *testing.T) {
	plugin := &CompliancePlugin{
		logger: hclog.NewNullLogger(),
		config: &internal.PluginConfig{ProjectIDs: []string{"project-a"}},
		// Fails the test if Eval ever tries to build a client.
		newBucketAPI: func(context.Context) (internal.BucketAPI, func() error, error) {
			t.Fatal("Cloud Storage client created although no bucket policy was requested")
			return nil, nil, nil
		},
	}

	// The path doesn't contain "gcp-storage-policies", so no behavior matches.
	resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{"/policies/unrelated-bundle.tar.gz"}}, nil)
	if err != nil {
		t.Fatalf("Eval() error = %v", err)
	}
	if resp.GetStatus() != proto.ExecutionStatus_SUCCESS {
		t.Fatalf("Eval() status = %v, want SUCCESS", resp.GetStatus())
	}
}

// stubBucketAPI returns one private bucket for every project.
type stubBucketAPI struct{}

func (stubBucketAPI) ListBuckets(context.Context, string) ([]*storage.BucketAttrs, error) {
	return []*storage.BucketAttrs{{Name: "example", Location: "US"}}, nil
}

func (stubBucketAPI) BucketIAMBindings(context.Context, string, *storage.BucketAttrs) ([]internal.IAMBinding, error) {
	return nil, nil
}

// TestEvalReportsFailureWhenPolicyEvaluationFails checks that a bundle that
// can't be evaluated (here, invalid Rego) gives a FAILURE status to match the
// returned error, even though the buckets were collected successfully.
func TestEvalReportsFailureWhenPolicyEvaluationFails(t *testing.T) {
	bundle := filepath.Join(t.TempDir(), "gcp-storage-policies")
	if err := os.Mkdir(bundle, 0o750); err != nil {
		t.Fatalf("create bundle: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "broken.rego"), []byte("not valid rego {"), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	plugin := &CompliancePlugin{
		logger: hclog.NewNullLogger(),
		config: &internal.PluginConfig{ProjectIDs: []string{"project-a"}},
		newBucketAPI: func(context.Context) (internal.BucketAPI, func() error, error) {
			return stubBucketAPI{}, nil, nil
		},
	}

	resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{bundle}}, nil)
	if err == nil {
		t.Fatal("Eval() error = nil, want the policy evaluation error")
	}
	if resp.GetStatus() != proto.ExecutionStatus_FAILURE {
		t.Fatalf("Eval() status = %v, want FAILURE", resp.GetStatus())
	}
}

// TestEvalFailsWhenNotConfigured checks that calling Eval before Configure
// returns FAILURE with an error rather than panicking on the nil config.
func TestEvalFailsWhenNotConfigured(t *testing.T) {
	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}

	resp, err := plugin.Eval(&proto.EvalRequest{}, nil)
	if err == nil || resp.GetStatus() != proto.ExecutionStatus_FAILURE {
		t.Fatalf("Eval() = %v, %v; want FAILURE with an error", resp, err)
	}
}

// TestSubjectTemplateLabelsAreDeclared checks that every label a subject
// template relies on is declared in its label schema: both the identity labels
// used to key the subject and the labels used in the title template. An
// undeclared label would leave subjects unmatched or titles unrendered.
func TestSubjectTemplateLabelsAreDeclared(t *testing.T) {
	for _, template := range buildSubjectTemplates() {
		declared := make(map[string]bool)
		for _, schema := range template.GetLabelSchema() {
			declared[schema.GetKey()] = true
		}
		// Labels that make up the subject's identity.
		for _, key := range template.GetIdentityLabelKeys() {
			if !declared[key] {
				t.Errorf("template %s: identity label %q is not in the label schema", template.GetName(), key)
			}
		}
		// Labels referenced by the title template ({{ .bucket_name }} etc.).
		for _, key := range []string{"bucket_name", "project_id", "location"} {
			if !declared[key] {
				t.Errorf("template %s: templated label %q is not in the label schema", template.GetName(), key)
			}
		}
	}
}

// TestSubjectTemplatesSelectOnProvider checks that every subject template only
// matches GCP evidence. Other plugins use the same generic types (the S3 plugin
// also has "bucket"), so the type alone could match their subjects.
func TestSubjectTemplatesSelectOnProvider(t *testing.T) {
	for _, template := range buildSubjectTemplates() {
		selectors := make(map[string]string)
		for _, selector := range template.GetSelectorLabels() {
			selectors[selector.GetKey()] = selector.GetValue()
		}
		if selectors["provider"] != "gcp" || selectors["type"] == "" {
			t.Errorf("template %s: selectors = %v, want provider=gcp and a type", template.GetName(), selectors)
		}
	}
}

// TestNewEvalContextHasDefaultTimeout checks that the context used for an
// Eval run has a deadline no further away than defaultEvalTimeout, so a hung
// GCP call can't block the agent forever.
func TestNewEvalContextHasDefaultTimeout(t *testing.T) {
	ctx, cancel := newEvalContext()
	defer cancel()

	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("newEvalContext() deadline missing")
	}

	remaining := time.Until(deadline)
	if remaining <= 0 || remaining > defaultEvalTimeout {
		t.Fatalf("newEvalContext() deadline remaining = %s, want within %s", remaining, defaultEvalTimeout)
	}
}
