package handlers_test

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"

	emulator "github.com/compliance-framework/plugin-gcp-storage/emulator"
)

// The suite does not say which fields a projection leaves out, how long a page is that nobody gave a size, or in which
// order the buckets come.
func TestListsOfBuckets(t *testing.T) {
	env := kittest.Start(t, emulator.Contract, emulator.Register, kittest.Scenario("many"))
	key, err := os.ReadFile(env.CredentialsFile)
	if err != nil {
		t.Fatal(err)
	}
	config, err := google.JWTConfigFromJSON(key, storage.DevstorageFullControlScope)
	if err != nil {
		t.Fatal(err)
	}
	client, err := storage.NewService(t.Context(), option.WithHTTPClient(config.Client(context.Background())), option.WithEndpoint(env.URL+"storage/v1/"))
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		projection string
		size       int64
		want       int
		more       bool
	}{
		{"full", 0, 200, true},
		{"full", 500, 200, true},
		{"noAcl", 0, 209, false}, // a page has up to 1000
	} {
		call := client.Buckets.List("example-prod").Projection(c.projection)
		if c.size > 0 {
			call = call.MaxResults(c.size)
		}
		got, err := call.Do()
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Items) != c.want || (got.NextPageToken != "") != c.more {
			t.Errorf("%s, maxResults %d: %d buckets and the token %q, want %d", c.projection, c.size, len(got.Items), got.NextPageToken, c.want)
		}
		if !slices.IsSortedFunc(got.Items, func(a, b *storage.Bucket) int { return slices.Compare([]byte(a.Name), []byte(b.Name)) }) {
			t.Errorf("%s: the buckets are not in the order of their names", c.projection)
		}
		if owner := got.Items[0].Owner != nil; owner != (c.projection == "full") {
			t.Errorf("%s: the answer has an owner: %t", c.projection, owner)
		}
	}
}
