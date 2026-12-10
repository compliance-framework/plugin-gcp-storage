package internal

import "testing"

func TestBuildBucketEvidenceContextLabels(t *testing.T) {
	bucket := BucketResource{
		Name:         "example",
		ProjectID:    "project-a",
		Location:     "europe-west2",
		ResourceName: BucketResourceName("example"),
	}

	ctx := BuildBucketEvidenceContext(bucket, map[string]string{
		"team":        "platform",
		"bucket_name": "should-not-win",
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
	if len(ctx.Labels) != len(want) {
		t.Errorf("labels = %v, want exactly %v", ctx.Labels, want)
	}
}

func TestBuildBucketEvidenceContextInventory(t *testing.T) {
	ctx := BuildBucketEvidenceContext(BucketResource{Name: "example", ProjectID: "project-a"}, nil)

	if len(ctx.Inventory) != 1 || ctx.Inventory[0].Identifier != "gcp-storage/project-a/example" {
		t.Fatalf("inventory = %v", ctx.Inventory)
	}
	if len(ctx.Subjects) != 2 || ctx.Subjects[1].Identifier != ctx.Inventory[0].Identifier {
		t.Fatalf("subjects = %v, want the component and the bucket's inventory item", ctx.Subjects)
	}
}
