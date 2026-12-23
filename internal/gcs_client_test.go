package internal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/storage"
	"github.com/googleapis/gax-go/v2"
	"github.com/hashicorp/go-hclog"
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
	// Keep the waits between retries short so tests stay fast.
	client.SetRetry(storage.WithBackoff(gax.Backoff{Initial: time.Millisecond, Max: time.Millisecond}))
	return newGCSBucketAPI(client)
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

	got, err := api.BucketIAMBindings(context.Background(), "project-a", &storage.BucketAttrs{Name: "example"})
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

// TestBucketIAMBindingsBillsProjectForRequesterPays checks that the bucket's
// project is named as the one to bill for Requester Pays buckets, which reject
// requests without it, and only for those, since it needs an extra permission.
func TestBucketIAMBindingsBillsProjectForRequesterPays(t *testing.T) {
	for _, test := range []struct {
		requesterPays bool
		want          string
	}{
		{requesterPays: true, want: "project-a"},
		{requesterPays: false, want: ""},
	} {
		var got string
		api := newTestBucketAPI(t, func(w http.ResponseWriter, r *http.Request) {
			got = r.URL.Query().Get("userProject")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":3}`))
		})

		bucket := &storage.BucketAttrs{Name: "example", RequesterPays: test.requesterPays}
		if _, err := api.BucketIAMBindings(context.Background(), "project-a", bucket); err != nil {
			t.Fatalf("BucketIAMBindings() error = %v", err)
		}
		if got != test.want {
			t.Errorf("requesterPays = %v: userProject = %q, want %q", test.requesterPays, got, test.want)
		}
	}
}

// TestCollectContinuesWhenOneBucketKeepsReturning503 checks that retries for a
// bucket that never recovers are limited, so the buckets after it are still
// collected instead of the run's whole deadline being spent on it.
func TestCollectContinuesWhenOneBucketKeepsReturning503(t *testing.T) {
	var attempts atomic.Int32
	api := newTestBucketAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/b/unhealthy/iam"):
			attempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		case strings.HasSuffix(r.URL.Path, "/iam"):
			_, _ = w.Write([]byte(`{"version":3}`))
		default:
			_, _ = w.Write([]byte(`{"items":[{"name":"unhealthy"},{"name":"healthy-1"},{"name":"healthy-2"}]}`))
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	datasets, err := CollectBucketDatasets(ctx, hclog.NewNullLogger(), api, []string{"project-a"})
	if err == nil || !strings.Contains(err.Error(), "unhealthy") {
		t.Errorf("CollectBucketDatasets() error = %v, want one naming the unhealthy bucket", err)
	}
	if len(datasets) != 2 || datasets[0].Bucket.Name != "healthy-1" || datasets[1].Bucket.Name != "healthy-2" {
		t.Errorf("CollectBucketDatasets() = %+v, want both healthy buckets", datasets)
	}
	if got := attempts.Load(); got != maxCallAttempts {
		t.Errorf("attempts = %d, want %d", got, maxCallAttempts)
	}
}

// TestCallsTimeOutWhenTheServerHangs checks that a request that never gets a
// response is given up on, which limiting retries alone would not do.
func TestCallsTimeOutWhenTheServerHangs(t *testing.T) {
	api := newTestBucketAPI(t, func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	api.listTimeout = 50 * time.Millisecond
	api.iamTimeout = 50 * time.Millisecond

	// Fallback so the test fails rather than hangs if the timeouts are lost.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := api.ListBuckets(ctx, "project-a"); err == nil {
		t.Error("ListBuckets() error = nil, want a timeout")
	}
	if _, err := api.BucketIAMBindings(ctx, "project-a", &storage.BucketAttrs{Name: "example"}); err == nil {
		t.Error("BucketIAMBindings() error = nil, want a timeout")
	}
	if ctx.Err() != nil {
		t.Error("calls ran until the caller's deadline, want their own timeouts to end them")
	}
}
