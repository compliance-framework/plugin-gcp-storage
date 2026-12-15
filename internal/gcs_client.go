package internal

import (
	"context"
	"errors"

	"cloud.google.com/go/storage"
	"google.golang.org/api/iterator"
)

// IAMBinding is one role binding from a bucket's IAM policy.
type IAMBinding struct {
	Role      string   `json:"role"`
	Members   []string `json:"members"`
	Condition string   `json:"condition,omitempty"`
}

// BucketAPI is the subset of the Cloud Storage API the collector needs.
// It exists so collection can be tested without real GCP credentials.
type BucketAPI interface {
	// ListBuckets returns the project's buckets. If listing fails part way
	// through, it returns the buckets read so far along with the error.
	ListBuckets(ctx context.Context, projectID string) ([]*storage.BucketAttrs, error)
	BucketIAMBindings(ctx context.Context, bucketName string) ([]IAMBinding, error)
}

type gcsBucketAPI struct {
	client *storage.Client
}

// NewGCSBucketAPI returns a BucketAPI backed by a Cloud Storage client that
// authenticates with Application Default Credentials.
func NewGCSBucketAPI(ctx context.Context) (BucketAPI, func() error, error) {
	client, err := storage.NewClient(ctx)
	if err != nil {
		return nil, nil, err
	}
	return &gcsBucketAPI{client: client}, client.Close, nil
}

func (g *gcsBucketAPI) ListBuckets(ctx context.Context, projectID string) ([]*storage.BucketAttrs, error) {
	it := g.client.Buckets(ctx, projectID)
	buckets := make([]*storage.BucketAttrs, 0)
	for {
		attrs, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return buckets, nil
		}
		if err != nil {
			return buckets, err
		}
		buckets = append(buckets, attrs)
	}
}

func (g *gcsBucketAPI) BucketIAMBindings(ctx context.Context, bucketName string) ([]IAMBinding, error) {
	// V3 is required to read policies that contain conditional bindings.
	policy, err := g.client.Bucket(bucketName).IAM().V3().Policy(ctx)
	if err != nil {
		return nil, err
	}

	bindings := make([]IAMBinding, 0, len(policy.Bindings))
	for _, binding := range policy.Bindings {
		if binding == nil {
			continue
		}
		entry := IAMBinding{
			Role:    binding.GetRole(),
			Members: append([]string(nil), binding.GetMembers()...),
		}
		if condition := binding.GetCondition(); condition != nil {
			entry.Condition = condition.GetExpression()
		}
		bindings = append(bindings, entry)
	}
	return bindings, nil
}
