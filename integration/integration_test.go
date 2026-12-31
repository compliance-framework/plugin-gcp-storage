// Package integration runs the plugin against the emulator in emulator/, with the harness's proxy between them. Each test
// also fails when a request or an answer breaks the specification of Cloud Storage, or when a request does not go to base_url.
package integration

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"

	emulator "github.com/compliance-framework/plugin-gcp-storage/emulator"
	"github.com/compliance-framework/plugin-gcp-storage/integration/plugintest"
)

var program string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "plugin")
		if err == nil {
			defer func() { _ = os.RemoveAll(dir) }()
			program, err = plugintest.Build(dir) // before Trap, which would keep go from downloading modules
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		kittest.Trap()
		return m.Run()
	}())
}

func start(t *testing.T, scenario string) *kittest.Env {
	t.Helper()
	return kittest.Start(t, emulator.Contract, emulator.Register, kittest.Scenario(scenario))
}

func run(t *testing.T, env *kittest.Env, projects ...string) plugintest.Result {
	t.Helper()
	if len(projects) == 0 {
		projects = []string{"example-prod", "example-shared"}
	}
	return plugintest.Run(t, program, env.CredentialsFile, map[string]string{"base_url": env.URL, "project_ids": strings.Join(projects, ",")})
}

// The policies get every bucket of every project, also those that are not on the first page.
func TestEveryBucketIsCollected(t *testing.T) {
	for _, scenario := range []string{"baseline", "many"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			env := start(t, scenario)
			got := run(t, env)
			if got.Err != nil {
				t.Fatal(got.Err)
			}
			held := env.State()["bucket"]
			if len(got.Inputs) != len(held) {
				t.Errorf("%d buckets were sent, want %d", len(got.Inputs), len(held))
			}
			for _, bucket := range held {
				if name := fmt.Sprint(bucket["name"]); got.Bucket(name) == nil {
					t.Errorf("%s was not sent", name)
				}
			}
		})
	}
}

// Each setting of a bucket comes to the policies under the name that they read.
func TestWhatThePoliciesGet(t *testing.T) {
	t.Parallel()
	got := run(t, start(t, "baseline"))
	if got.Err != nil {
		t.Fatal(got.Err)
	}
	input := got.Bucket("audit-logs")
	if input == nil {
		t.Fatal("audit-logs was not sent")
	}
	context := input["bucket_context"].(map[string]any)
	want := map[string]any{
		"bucket_name": "audit-logs", "project_id": "example-prod", "location": "eu", "labels_present": true,
		"is_public": false, "public_access_prevention_enforced": true, "uniform_bucket_level_access_enabled": true,
		"uses_cmek": true, "is_versioned": true, "retention_policy_enabled": true, "retention_policy_locked": true,
		"retention_period_days": 30.0, "soft_delete_enabled": true, "soft_delete_retention_days": 7.0,
		"logging_enabled": true, "website_configured": false,
	}
	if !reflect.DeepEqual(context["current"], want) {
		t.Errorf("bucket_context.current is %v, want %v", context["current"], want)
	}
	if labels := context["labels"].(map[string]any); labels["log_archive"] != "true" {
		t.Errorf("bucket_context.labels is %v", labels)
	}
	bindings := context["iam"].(map[string]any)["bindings"].([]any)
	if len(bindings) != 3 || bindings[2].(map[string]any)["condition"] == nil {
		t.Errorf("the bindings are %v, want three, the last with its condition", bindings)
	}
}

// What could not be read is left out, everything else is sent, and the run ends with an error that names it.
func TestWhatCannotBeRead(t *testing.T) {
	for _, c := range []struct {
		scenario, named string
		missing, sent   []string
	}{
		{"iam-refused", "app-data", []string{"app-data"}, []string{"audit-logs", "usage-logs", "partner-exchange"}},
		{"project-refused", "example-prod", []string{"app-data", "audit-logs", "usage-logs"}, []string{"partner-exchange"}},
		{"second-page-refused", "example-prod", []string{"usage-logs"}, []string{"app-data", "audit-logs", "partner-exchange"}},
	} {
		t.Run(c.scenario, func(t *testing.T) {
			t.Parallel()
			got := run(t, start(t, c.scenario))
			if got.Err == nil || !strings.Contains(got.Err.Error(), c.named) {
				t.Errorf("the plugin ended with %v, want an error that names %s", got.Err, c.named)
			}
			for _, name := range c.missing {
				if input := got.Bucket(name); input != nil {
					t.Errorf("%s was sent, and could not be read: %v", name, input)
				}
			}
			for _, name := range c.sent {
				if got.Bucket(name) == nil {
					t.Errorf("%s was not sent, and nothing kept the plugin from reading it", name)
				}
			}
		})
	}
}

// Without an answer there is nothing to report on. The library tries 429 and 503 again, for up to 15 seconds.
func TestNoEvidenceWithoutAnAnswer(t *testing.T) {
	for _, scenario := range []string{"token-revoked", "rate-limited", "server-error"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			if got := run(t, start(t, scenario), "example-prod"); got.Err == nil || len(got.Evidence) != 0 {
				t.Errorf("the plugin ended with %v and %d pieces of evidence, want an error and none", got.Err, len(got.Evidence))
			}
		})
	}
}

// A call that comes too soon is made again.
func TestOneRefusalForTheRateLimit(t *testing.T) {
	t.Parallel()
	got := run(t, start(t, "rate-limited-once"))
	if got.Err != nil {
		t.Fatal(got.Err)
	}
	if got.Bucket("app-data") == nil {
		t.Error("app-data was not sent")
	}
}

// Two runs write to the same evidence streams.
func TestTheEvidenceKeepsItsIds(t *testing.T) {
	t.Parallel()
	env := start(t, "baseline")
	first, second := run(t, env), run(t, env)
	if len(first.Evidence) == 0 || !slices.Equal(first.Evidence, second.Evidence) {
		t.Errorf("the ids of the evidence are %v, and then %v", first.Evidence, second.Evidence)
	}
}
