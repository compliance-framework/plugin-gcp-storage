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

type fakeBucketAPI struct {
	bucketsByProject map[string][]*storage.BucketAttrs
	listErrors       map[string]error
	bindingsByBucket map[string][]IAMBinding
	iamErrors        map[string]error
}

func (f *fakeBucketAPI) ListBuckets(_ context.Context, projectID string) ([]*storage.BucketAttrs, error) {
	if err := f.listErrors[projectID]; err != nil {
		return nil, err
	}
	return f.bucketsByProject[projectID], nil
}

func (f *fakeBucketAPI) BucketIAMBindings(_ context.Context, bucketName string) ([]IAMBinding, error) {
	if err := f.iamErrors[bucketName]; err != nil {
		return nil, err
	}
	return f.bindingsByBucket[bucketName], nil
}

func TestBucketDatasetFromAttrsForHardenedBucket(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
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
	bindings := []IAMBinding{{Role: "roles/storage.objectViewer", Members: []string{"group:auditors@example.com"}}}

	dataset := BucketDatasetFromAttrs("project-a", attrs, bindings)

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

func TestBucketDatasetFromAttrsDetectsPublicMembers(t *testing.T) {
	bindings := []IAMBinding{
		{Role: "roles/storage.objectViewer", Members: []string{"allUsers", "user:a@example.com"}},
		{Role: "roles/storage.legacyBucketReader", Members: []string{"allAuthenticatedUsers"}},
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

func TestCollectBucketDatasetsContinuesPastErrors(t *testing.T) {
	api := &fakeBucketAPI{
		bucketsByProject: map[string][]*storage.BucketAttrs{
			"project-a": {
				{Name: "good-bucket", Location: "US"},
				{Name: "locked-down-bucket", Location: "US"},
				nil,
				{Name: ""},
			},
			"project-c": {{Name: "other-bucket", Location: "EU"}},
		},
		listErrors: map[string]error{"project-b": errors.New("permission denied")},
		iamErrors:  map[string]error{"locked-down-bucket": errors.New("forbidden")},
	}

	datasets, err := CollectBucketDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a", "project-b", "project-c"})

	names := make([]string, 0, len(datasets))
	for _, dataset := range datasets {
		names = append(names, dataset.Bucket.ProjectID+"/"+dataset.Bucket.Name)
	}
	if !slices.Equal(names, []string{"project-a/good-bucket", "project-c/other-bucket"}) {
		t.Errorf("collected %v, want the two readable buckets", names)
	}

	if err == nil {
		t.Fatal("CollectBucketDatasets() error = nil, want the list and IAM errors")
	}
	for _, want := range []string{"project-b", "locked-down-bucket"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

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
