package internal

import (
	"slices"
	"strings"
	"testing"
)

// The project to scan is resolved in this order:
//  1. project_ids (comma separated list)
//  2. project_id (single project)
//  3. the GOOGLE_CLOUD_PROJECT environment variable
// The ResolveProjectIDs tests below cover each step of that order.

// TestResolveProjectIDsPrefersProjectIDsList checks that project_ids wins over
// both project_id and the environment, and that the list is cleaned up:
// whitespace is trimmed, empty entries are dropped and duplicates are removed
// while keeping the original order.
func TestResolveProjectIDsPrefersProjectIDsList(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "env-project")

	got, err := ResolveProjectIDs(map[string]string{
		// Padded, duplicated and with empty entries on purpose.
		"project_ids": " project-a, project-b ,project-a,, ",
		"project_id":  "single-project",
	})
	want := []string{"project-a", "project-b"}
	if err != nil {
		t.Fatalf("ResolveProjectIDs() error = %v", err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ResolveProjectIDs() = %v, want %v", got, want)
	}
}

// TestResolveProjectIDsFallsBackToProjectID checks that a project_ids value
// containing only whitespace is treated as unset, so project_id is used
// (trimmed) and the environment variable is still ignored.
func TestResolveProjectIDsFallsBackToProjectID(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "env-project")

	got, err := ResolveProjectIDs(map[string]string{"project_ids": "  ", "project_id": " single-project "})
	if err != nil {
		t.Fatalf("ResolveProjectIDs() error = %v", err)
	}
	if !slices.Equal(got, []string{"single-project"}) {
		t.Fatalf("ResolveProjectIDs() = %v, want [single-project]", got)
	}
}

// TestResolveProjectIDsFallsBackToEnvironment checks that with neither config
// key set, the project comes from GOOGLE_CLOUD_PROJECT.
func TestResolveProjectIDsFallsBackToEnvironment(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "env-project")

	got, err := ResolveProjectIDs(map[string]string{})
	if err != nil {
		t.Fatalf("ResolveProjectIDs() error = %v", err)
	}
	if !slices.Equal(got, []string{"env-project"}) {
		t.Fatalf("ResolveProjectIDs() = %v, want [env-project]", got)
	}
}

// TestParseConfigRequiresAProject checks that ParseConfig errors when no
// project can be resolved from any of the three sources.
func TestParseConfigRequiresAProject(t *testing.T) {
	// Blank the env fallback so the developer's own setting can't leak in.
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")

	if _, err := ParseConfig(map[string]string{}); err == nil {
		t.Fatal("ParseConfig() error = nil, want an error when no project is configured")
	}
}

// TestParseConfigRejectsSeveralProjectsInProjectID checks that a list in
// project_id is a config error that points to project_ids, rather than all but
// the first project being silently left out of the scan.
func TestParseConfigRejectsSeveralProjectsInProjectID(t *testing.T) {
	_, err := ParseConfig(map[string]string{"project_id": "project-a,project-b"})
	if err == nil || !strings.Contains(err.Error(), "project_ids") {
		t.Fatalf("ParseConfig() error = %v, want an error pointing to project_ids", err)
	}
}

// TestParseConfigReadsPolicyLabels checks that policy_labels, given as a JSON
// object string, is decoded into the map of extra labels added to evidence.
func TestParseConfigReadsPolicyLabels(t *testing.T) {
	config, err := ParseConfig(map[string]string{
		"project_id":    "project-a",
		"policy_labels": `{"team":"platform"}`,
	})
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	if config.PolicyLabels["team"] != "platform" {
		t.Fatalf("ParseConfig() policy labels = %v, want team=platform", config.PolicyLabels)
	}
}

// TestParseConfigRejectsInvalidPolicyLabels checks that policy_labels which
// isn't valid JSON is reported as a config error rather than ignored.
func TestParseConfigRejectsInvalidPolicyLabels(t *testing.T) {
	_, err := ParseConfig(map[string]string{
		"project_id":    "project-a",
		"policy_labels": `not-json`,
	})
	if err == nil {
		t.Fatal("ParseConfig() error = nil, want an error for invalid policy_labels")
	}
}

// TestParseConfigReadsBaseURL checks which addresses base_url takes, and that a
// refused one is not repeated in the error.
func TestParseConfigReadsBaseURL(t *testing.T) {
	for value, want := range map[string]string{
		"":                               "",
		" https://storage.example.com/ ": "https://storage.example.com",
		"http://127.0.0.1:8080":          "http://127.0.0.1:8080",
		"https://proxy.example.com/gcs/": "https://proxy.example.com/gcs",
	} {
		config, err := ParseConfig(map[string]string{"project_id": "project-a", "base_url": value})
		if err != nil {
			t.Errorf("ParseConfig(base_url = %q) error = %v", value, err)
		} else if config.BaseURL != want {
			t.Errorf("ParseConfig(base_url = %q).BaseURL = %q, want %q", value, config.BaseURL, want)
		}
	}
	for _, value := range []string{
		"storage.example.com", "ftp://storage.example.com", "https://", "https://user:hunter2@storage.example.com",
		"https://storage.example.com?key=hunter2", "https://storage.example.com/#", "https://hunter2 .example.com",
	} {
		_, err := ParseConfig(map[string]string{"project_id": "project-a", "base_url": value})
		if err == nil {
			t.Errorf("ParseConfig(base_url = %q) error = nil, want one", value)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("ParseConfig(base_url = %q) error = %q, which repeats the value", value, err)
		}
	}
}
