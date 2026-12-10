package internal

import "testing"

// TestBuildBucketEvidenceContextLabels checks the labels attached to a
// bucket's evidence: the bucket's identity labels are always present, extra
// labels from policy_labels are added, and an extra label can't override an
// identity label (here bucket_name), so evidence can't be attributed to the
// wrong bucket through config.
func TestBuildBucketEvidenceContextLabels(t *testing.T) {
	bucket := BucketResource{
		Name:         "example",
		ProjectID:    "project-a",
		Location:     "europe-west2",
		ResourceName: BucketResourceName("example"),
	}

	ctx := BuildBucketEvidenceContext(bucket, map[string]string{
		"team":        "platform",       // extra label: should be added
		"bucket_name": "should-not-win", // clashes with an identity label: should be ignored
	})

	want := map[string]string{
		"provider":      "gcp",
		"type":          "bucket",
		"bucket_name":   "example",
		"project_id":    "project-a",
		"location":      "europe-west2",
		"resource_name": "//storage.googleapis.com/example",
		"team":          "platform",
	}
	for key, value := range want {
		if ctx.Labels[key] != value {
			t.Errorf("label %s = %q, want %q", key, ctx.Labels[key], value)
		}
	}
	// No labels beyond the expected set.
	if len(ctx.Labels) != len(want) {
		t.Errorf("labels = %v, want exactly %v", ctx.Labels, want)
	}
}

// TestBuildBucketEvidenceContextInventory checks that each bucket produces one
// inventory item with a stable "gcp-storage/<project>/<bucket>" identifier,
// and that the evidence has two subjects: the shared Cloud Storage component
// and that inventory item.
func TestBuildBucketEvidenceContextInventory(t *testing.T) {
	ctx := BuildBucketEvidenceContext(BucketResource{Name: "example", ProjectID: "project-a"}, nil)

	if len(ctx.Inventory) != 1 || ctx.Inventory[0].Identifier != "gcp-storage/project-a/example" {
		t.Fatalf("inventory = %v", ctx.Inventory)
	}
	// Subjects[0] is the component; Subjects[1] must point at the inventory item.
	if len(ctx.Subjects) != 2 || ctx.Subjects[1].Identifier != ctx.Inventory[0].Identifier {
		t.Fatalf("subjects = %v, want the component and the bucket's inventory item", ctx.Subjects)
	}
}
