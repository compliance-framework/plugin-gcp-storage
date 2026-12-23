package internal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"cloud.google.com/go/storage"
	"google.golang.org/api/option"
)

// newTestBucketAPI returns the real client talking to a local HTTP server that
// answers with handler.
func newTestBucketAPI(t *testing.T, handler http.HandlerFunc) *gcsBucketAPI {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	client, err := storage.NewClient(context.Background(), option.WithEndpoint(server.URL), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return &gcsBucketAPI{client: client}
}

// TestListBucketsReturnsEarlierPagesOnError checks that when a later page of a
// listing fails, the buckets from the earlier pages are returned with the
// error. It runs the real client against a local HTTP server.
func TestListBucketsReturnsEarlierPagesOnError(t *testing.T) {
	api := newTestBucketAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("pageToken") != "" {
			// 403 is not retried by the client.
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"forbidden"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"name":"first-page-bucket"}],"nextPageToken":"page-2"}`))
	})

	buckets, err := api.ListBuckets(context.Background(), "project-a")
	if err == nil {
		t.Fatal("ListBuckets() error = nil, want the second page's error")
	}
	if len(buckets) != 1 || buckets[0].Name != "first-page-bucket" {
		t.Fatalf("ListBuckets() = %+v, want the first page's bucket", buckets)
	}
}

// TestBucketIAMBindingsReadsConditionalBindings checks that the IAM policy is
// requested as version 3, without which GCP leaves out or rejects conditional
// bindings, and that role, members and condition are all mapped.
func TestBucketIAMBindingsReadsConditionalBindings(t *testing.T) {
	var path, version string
	api := newTestBucketAPI(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		version = r.URL.Query().Get("optionsRequestedPolicyVersion")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":3,"bindings":[
			{"role":"roles/storage.objectViewer","members":["allUsers","group:auditors@example.com"]},
			{"role":"roles/storage.admin","members":["user:admin@example.com"],
			 "condition":{"title":"expires","expression":"request.time < timestamp('2027-01-01T00:00:00Z')"}}
		]}`))
	})

	got, err := api.BucketIAMBindings(context.Background(), "example")
	if err != nil {
		t.Fatalf("BucketIAMBindings() error = %v", err)
	}
	if !strings.HasSuffix(path, "/b/example/iam") {
		t.Errorf("request path = %q, want the example bucket's IAM policy", path)
	}
	if version != "3" {
		t.Errorf("optionsRequestedPolicyVersion = %q, want 3", version)
	}
	want := []IAMBinding{
		{Role: "roles/storage.objectViewer", Members: []string{"allUsers", "group:auditors@example.com"}},
		{Role: "roles/storage.admin", Members: []string{"user:admin@example.com"}, Condition: "request.time < timestamp('2027-01-01T00:00:00Z')"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("BucketIAMBindings() = %+v, want %+v", got, want)
	}
}
