package internal

import (
	"slices"
	"testing"
)

func TestResolveProjectIDsPrefersProjectIDsList(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "env-project")

	got := ResolveProjectIDs(map[string]string{
		"project_ids": " project-a, project-b ,project-a,, ",
		"project_id":  "single-project",
	})
	want := []string{"project-a", "project-b"}
	if !slices.Equal(got, want) {
		t.Fatalf("ResolveProjectIDs() = %v, want %v", got, want)
	}
}

func TestResolveProjectIDsFallsBackToProjectID(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "env-project")

	got := ResolveProjectIDs(map[string]string{"project_ids": "  ", "project_id": " single-project "})
	if !slices.Equal(got, []string{"single-project"}) {
		t.Fatalf("ResolveProjectIDs() = %v, want [single-project]", got)
	}
}

func TestResolveProjectIDsFallsBackToEnvironment(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "env-project")

	got := ResolveProjectIDs(map[string]string{})
	if !slices.Equal(got, []string{"env-project"}) {
		t.Fatalf("ResolveProjectIDs() = %v, want [env-project]", got)
	}
}

func TestParseConfigRequiresAProject(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")

	if _, err := ParseConfig(map[string]string{}); err == nil {
		t.Fatal("ParseConfig() error = nil, want an error when no project is configured")
	}
}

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

func TestParseConfigRejectsInvalidPolicyLabels(t *testing.T) {
	_, err := ParseConfig(map[string]string{
		"project_id":    "project-a",
		"policy_labels": `not-json`,
	})
	if err == nil {
		t.Fatal("ParseConfig() error = nil, want an error for invalid policy_labels")
	}
}
