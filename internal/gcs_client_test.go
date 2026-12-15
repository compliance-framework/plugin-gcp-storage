package internal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"cloud.google.com/go/storage"
	"google.golang.org/api/option"
)

// TestListBucketsReturnsEarlierPagesOnError checks that when a later page of a
// listing fails, the buckets from the earlier pages are returned with the
// error. It runs the real client against a local HTTP server.
func TestListBucketsReturnsEarlierPagesOnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("pageToken") != "" {
			// 403 is not retried by the client.
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"forbidden"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"name":"first-page-bucket"}],"nextPageToken":"page-2"}`))
	}))
	defer server.Close()

	client, err := storage.NewClient(context.Background(), option.WithEndpoint(server.URL), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	buckets, err := (&gcsBucketAPI{client: client}).ListBuckets(context.Background(), "project-a")
	if err == nil {
		t.Fatal("ListBuckets() error = nil, want the second page's error")
	}
	if len(buckets) != 1 || buckets[0].Name != "first-page-bucket" {
		t.Fatalf("ListBuckets() = %+v, want the first page's bucket", buckets)
	}
}
