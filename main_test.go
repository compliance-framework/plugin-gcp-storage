package main

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/compliance-framework/agent/runner/proto"
	"github.com/compliance-framework/plugin-gcp-storage/internal"
	"github.com/hashicorp/go-hclog"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestConfigureStoresPolicyData(t *testing.T) {
	policyData, err := structpb.NewStruct(map[string]interface{}{
		"approved_values": []interface{}{"data_value"},
	})
	if err != nil {
		t.Fatalf("build policy data: %v", err)
	}

	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}
	config := map[string]string{"project_id": "project-a"}

	if _, err := plugin.Configure(&proto.ConfigureRequest{Config: config, PolicyData: policyData}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	values, ok := plugin.policyData["approved_values"].([]interface{})
	if !ok || len(values) != 1 || values[0] != "data_value" {
		t.Fatalf("unexpected policy data: %#v", plugin.policyData)
	}

	if _, err := plugin.Configure(&proto.ConfigureRequest{Config: config}); err != nil {
		t.Fatalf("reconfigure: %v", err)
	}
	if plugin.policyData != nil {
		t.Fatalf("expected policy data to be cleared, got %#v", plugin.policyData)
	}
}

func TestConfigureFailsWithoutAProject(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")

	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}
	if _, err := plugin.Configure(&proto.ConfigureRequest{}); err == nil {
		t.Fatal("Configure() error = nil, want an error when no project is configured")
	}
}

func TestSupportedPolicyBehaviors(t *testing.T) {
	if got := supportedPolicyBehaviors(); !slices.Equal(got, []string{"bucket"}) {
		t.Fatalf("supportedPolicyBehaviors() = %v, want [bucket]", got)
	}
}

func TestDefaultPolicyBehaviorMatchesGCSBundles(t *testing.T) {
	request := (&proto.EvalRequest{PolicyPaths: []string{
		"ghcr.io/compliance-framework/plugin-gcp-storage-policies:v0.1.0",
		"/home/me/plugin-gcp-storage-policies/dist/bundle.tar.gz",
		"ghcr.io/compliance-framework/plugin-aws-s3-policies:v0.1.4",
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

func TestBuildRequiredDatasetsForBucketPolicies(t *testing.T) {
	required := buildRequiredDatasets(map[string][]string{
		"bucket": {"/tmp/bundle.tar.gz"},
	})
	if !required["buckets"] {
		t.Fatalf("buildRequiredDatasets() = %v, want buckets dataset to be required", required)
	}
}

func TestEvalSkipsCollectionWhenNoBucketPoliciesMatch(t *testing.T) {
	plugin := &CompliancePlugin{
		logger: hclog.NewNullLogger(),
		config: &internal.PluginConfig{ProjectIDs: []string{"project-a"}},
		newBucketAPI: func(context.Context) (internal.BucketAPI, func() error, error) {
			t.Fatal("Cloud Storage client created although no bucket policy was requested")
			return nil, nil, nil
		},
	}

	resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{"/policies/unrelated-bundle.tar.gz"}}, nil)
	if err != nil {
		t.Fatalf("Eval() error = %v", err)
	}
	if resp.GetStatus() != proto.ExecutionStatus_SUCCESS {
		t.Fatalf("Eval() status = %v, want SUCCESS", resp.GetStatus())
	}
}

func TestEvalFailsWhenNotConfigured(t *testing.T) {
	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}

	resp, err := plugin.Eval(&proto.EvalRequest{}, nil)
	if err == nil || resp.GetStatus() != proto.ExecutionStatus_FAILURE {
		t.Fatalf("Eval() = %v, %v; want FAILURE with an error", resp, err)
	}
}

func TestSubjectTemplateLabelsAreDeclared(t *testing.T) {
	for _, template := range buildSubjectTemplates() {
		declared := make(map[string]bool)
		for _, schema := range template.GetLabelSchema() {
			declared[schema.GetKey()] = true
		}
		for _, key := range template.GetIdentityLabelKeys() {
			if !declared[key] {
				t.Errorf("template %s: identity label %q is not in the label schema", template.GetName(), key)
			}
		}
		for _, key := range []string{"bucket_name", "project_id", "location"} {
			if !declared[key] {
				t.Errorf("template %s: templated label %q is not in the label schema", template.GetName(), key)
			}
		}
	}
}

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
