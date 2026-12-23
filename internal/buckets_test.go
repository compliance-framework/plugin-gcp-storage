package internal

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/storage"
	"github.com/hashicorp/go-hclog"
)

// fakeBucketAPI is an in-memory stand-in for the Cloud Storage API so the
// collector can be tested without GCP credentials. Buckets and IAM bindings
// are returned from the maps; an entry in listErrors or iamErrors makes the
// matching project or bucket fail, to simulate permission errors. A project
// with both buckets and a list error simulates a listing that fails part way.
type fakeBucketAPI struct {
	bucketsByProject map[string][]*storage.BucketAttrs
	listErrors       map[string]error
	bindingsByBucket map[string][]IAMBinding
	iamErrors        map[string]error
}

func (f *fakeBucketAPI) ListBuckets(_ context.Context, projectID string) ([]*storage.BucketAttrs, error) {
	if err := f.listErrors[projectID]; err != nil {
		return f.bucketsByProject[projectID], err
	}
	return f.bucketsByProject[projectID], nil
}

func (f *fakeBucketAPI) BucketIAMBindings(_ context.Context, _ string, bucket *storage.BucketAttrs) ([]IAMBinding, error) {
	if err := f.iamErrors[bucket.Name]; err != nil {
		return nil, err
	}
	return f.bindingsByBucket[bucket.Name], nil
}

// TestBucketDatasetFromAttrsForHardenedBucket checks the mapping from the GCS
// SDK's BucketAttrs to the policy input for a bucket with every control turned
// on. It covers the identity fields (resource name, lower-cased location,
// project number, RFC3339 creation date) and every flag in the flat "current"
// summary that policies read, including durations converted to whole days.
func TestBucketDatasetFromAttrsForHardenedBucket(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	// A bucket with every control enabled. The upper-case location is what the
	// GCS API returns.
	attrs := &storage.BucketAttrs{
		Name:                     "evidence-archive",
		Location:                 "EUROPE-WEST2",
		LocationType:             "region",
		StorageClass:             "STANDARD",
		Created:                  created,
		ProjectNumber:            123456789,
		Labels:                   map[string]string{"evidence": "true"},
		PublicAccessPrevention:   storage.PublicAccessPreventionEnforced,
		UniformBucketLevelAccess: storage.UniformBucketLevelAccess{Enabled: true},
		VersioningEnabled:        true,
		Encryption:               &storage.BucketEncryption{DefaultKMSKeyName: "projects/p/locations/europe-west2/keyRings/r/cryptoKeys/k"},
		RetentionPolicy:          &storage.RetentionPolicy{RetentionPeriod: 90 * 24 * time.Hour, IsLocked: true},
		SoftDeletePolicy:         &storage.SoftDeletePolicy{RetentionDuration: 7 * 24 * time.Hour},
		Logging:                  &storage.BucketLogging{LogBucket: "access-logs", LogObjectPrefix: "evidence-archive"},
	}
	// A non-public binding: the bucket should not be reported as public.
	bindings := []IAMBinding{{Role: "roles/storage.objectViewer", Members: []string{"group:auditors@example.com"}}}

	dataset := BucketDatasetFromAttrs("project-a", attrs, bindings)

	// Identity fields in input.bucket.
	if dataset.Bucket.ResourceName != "//storage.googleapis.com/evidence-archive" {
		t.Errorf("ResourceName = %q", dataset.Bucket.ResourceName)
	}
	if dataset.Bucket.Location != "europe-west2" {
		t.Errorf("Location = %q, want lower-cased europe-west2", dataset.Bucket.Location)
	}
	if dataset.Bucket.ProjectNumber != "123456789" {
		t.Errorf("ProjectNumber = %q", dataset.Bucket.ProjectNumber)
	}
	if dataset.Bucket.CreationDate != "2026-01-02T03:04:05Z" {
		t.Errorf("CreationDate = %q", dataset.Bucket.CreationDate)
	}
	if dataset.Context.PublicAccessPrevention != "enforced" {
		t.Errorf("PublicAccessPrevention = %q, want enforced", dataset.Context.PublicAccessPrevention)
	}

	// The flat summary policies read from input.bucket_context.current.
	// Retention and soft delete are reported in days (90 and 7 here).
	current := dataset.Context.Current
	want := BucketCurrent{
		BucketName:                      "evidence-archive",
		ProjectID:                       "project-a",
		Location:                        "europe-west2",
		LabelsPresent:                   true,
		IsPublic:                        false,
		PublicAccessPreventionEnforced:  true,
		UniformBucketLevelAccessEnabled: true,
		UsesCMEK:                        true,
		IsVersioned:                     true,
		RetentionPolicyEnabled:          true,
		RetentionPolicyLocked:           true,
		RetentionPeriodDays:             90,
		SoftDeleteEnabled:               true,
		SoftDeleteRetentionDays:         7,
		LoggingEnabled:                  true,
		WebsiteConfigured:               false,
	}
	if current != want {
		t.Errorf("Current =\n%+v\nwant\n%+v", current, want)
	}
}

// TestBucketDatasetFromAttrsForDefaultBucket checks the opposite case: a
// bucket created with GCP defaults (no optional settings, no IAM bindings)
// must report every control as off, so policies flag it rather than passing it
// because a nil setting was misread as enabled.
func TestBucketDatasetFromAttrsForDefaultBucket(t *testing.T) {
	attrs := &storage.BucketAttrs{
		Name:                   "scratch",
		Location:               "US",
		PublicAccessPrevention: storage.PublicAccessPreventionInherited,
	}

	dataset := BucketDatasetFromAttrs("project-a", attrs, nil)
	current := dataset.Context.Current

	if dataset.Context.PublicAccessPrevention != "inherited" {
		t.Errorf("PublicAccessPrevention = %q, want inherited", dataset.Context.PublicAccessPrevention)
	}
	if current.PublicAccessPreventionEnforced || current.UniformBucketLevelAccessEnabled || current.UsesCMEK ||
		current.IsVersioned || current.RetentionPolicyEnabled || current.SoftDeleteEnabled || current.LoggingEnabled ||
		current.IsPublic || current.LabelsPresent {
		t.Errorf("Current = %+v, want every control reported as off", current)
	}
}

// TestBucketDatasetFromAttrsDetectsPublicMembers checks public access
// detection from IAM. A bucket is public when allUsers (anyone) or
// allAuthenticatedUsers (any Google account) is bound to any role. The public
// members and the roles they hold are listed sorted, and every binding,
// public or not, is kept in the input.
func TestBucketDatasetFromAttrsDetectsPublicMembers(t *testing.T) {
	bindings := []IAMBinding{
		// Public members mixed with private ones in the same binding.
		{Role: "roles/storage.objectViewer", Members: []string{"allUsers", "user:a@example.com"}},
		{Role: "roles/storage.legacyBucketReader", Members: []string{"allAuthenticatedUsers"}},
		// A private-only binding: its role must not appear in PublicRoles.
		{Role: "roles/storage.admin", Members: []string{"group:admins@example.com"}},
	}

	dataset := BucketDatasetFromAttrs("project-a", &storage.BucketAttrs{Name: "site", Location: "US"}, bindings)

	if !dataset.Context.Current.IsPublic {
		t.Fatal("IsPublic = false, want true when allUsers is bound")
	}
	if got := dataset.Context.IAM.PublicMembers; !slices.Equal(got, []string{"allAuthenticatedUsers", "allUsers"}) {
		t.Errorf("PublicMembers = %v", got)
	}
	if got := dataset.Context.IAM.PublicRoles; !slices.Equal(got, []string{"roles/storage.legacyBucketReader", "roles/storage.objectViewer"}) {
		t.Errorf("PublicRoles = %v", got)
	}
	if len(dataset.Context.IAM.Bindings) != 3 {
		t.Errorf("Bindings = %v, want all 3 bindings kept", dataset.Context.IAM.Bindings)
	}
}

// TestCollectBucketDatasetsContinuesPastErrors checks that one failure doesn't
// stop the whole collection. A project that can't be listed and a bucket whose
// IAM policy can't be read are both skipped, the remaining buckets are still
// collected, and the returned error names each failure so it shows in the
// agent logs.
func TestCollectBucketDatasetsContinuesPastErrors(t *testing.T) {
	api := &fakeBucketAPI{
		bucketsByProject: map[string][]*storage.BucketAttrs{
			"project-a": {
				{Name: "good-bucket", Location: "US"},        // collected
				{Name: "locked-down-bucket", Location: "US"}, // IAM read fails: skipped
				nil,        // malformed API result: skipped
				{Name: ""}, // unnamed bucket: skipped
			},
			"project-c": {{Name: "other-bucket", Location: "EU"}}, // collected after project-b fails
		},
		listErrors: map[string]error{"project-b": errors.New("permission denied")},
		iamErrors:  map[string]error{"locked-down-bucket": errors.New("forbidden")},
	}

	datasets, err := CollectBucketDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a", "project-b", "project-c"})

	// Only the two readable buckets come back, in project order.
	names := make([]string, 0, len(datasets))
	for _, dataset := range datasets {
		names = append(names, dataset.Bucket.ProjectID+"/"+dataset.Bucket.Name)
	}
	if !slices.Equal(names, []string{"project-a/good-bucket", "project-c/other-bucket"}) {
		t.Errorf("collected %v, want the two readable buckets", names)
	}

	// Both failures are reported together in the joined error.
	if err == nil {
		t.Fatal("CollectBucketDatasets() error = nil, want the list and IAM errors")
	}
	for _, want := range []string{"project-b", "locked-down-bucket"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// TestCollectBucketDatasetsKeepsBucketsListedBeforeAnError checks that when a
// project's listing fails part way through, the buckets already listed are
// still collected and the listing error is still returned.
func TestCollectBucketDatasetsKeepsBucketsListedBeforeAnError(t *testing.T) {
	api := &fakeBucketAPI{
		bucketsByProject: map[string][]*storage.BucketAttrs{"project-a": {{Name: "first-page-bucket", Location: "US"}}},
		listErrors:       map[string]error{"project-a": errors.New("backend error")},
	}

	datasets, err := CollectBucketDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a"})

	if len(datasets) != 1 || datasets[0].Bucket.Name != "first-page-bucket" {
		t.Errorf("collected %+v, want first-page-bucket", datasets)
	}
	if err == nil || !strings.Contains(err.Error(), "project-a") {
		t.Errorf("CollectBucketDatasets() error = %v, want the project-a list error", err)
	}
}

// TestBuildBucketPolicyInputIncludesBucketAndContext checks the shape of the
// input document Rego policies receive. It must have input.bucket (identity)
// and input.bucket_context.current (the flat summary), using the snake_case
// JSON keys the policies are written against, e.g. current.is_public.
func TestBuildBucketPolicyInputIncludesBucketAndContext(t *testing.T) {
	dataset := BucketDatasetFromAttrs("project-a", &storage.BucketAttrs{Name: "example", Location: "US"}, nil)

	input, err := BuildBucketPolicyInput(dataset)
	if err != nil {
		t.Fatalf("BuildBucketPolicyInput() error = %v", err)
	}

	bucket, ok := input["bucket"].(map[string]interface{})
	if !ok || bucket["name"] != "example" || bucket["project_id"] != "project-a" {
		t.Fatalf("input.bucket = %#v", input["bucket"])
	}
	bucketContext, ok := input["bucket_context"].(map[string]interface{})
	if !ok {
		t.Fatalf("input.bucket_context = %#v", input["bucket_context"])
	}
	current, ok := bucketContext["current"].(map[string]interface{})
	if !ok || current["is_public"] != false {
		t.Fatalf("input.bucket_context.current = %#v", bucketContext["current"])
	}
}
