package internal

import (
	"context"
	"errors"
	"time"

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

// Limits on Cloud Storage calls. By default the client retries 408, 429 and 5xx
// responses until its context ends, so without these one failing bucket could
// use up the whole run's time.
const (
	maxCallAttempts    = 5
	listBucketsTimeout = 2 * time.Minute // all pages of one project
	iamPolicyTimeout   = 30 * time.Second
)

type gcsBucketAPI struct {
	client      *storage.Client
	listTimeout time.Duration
	iamTimeout  time.Duration
}

func newGCSBucketAPI(client *storage.Client) *gcsBucketAPI {
	client.SetRetry(storage.WithMaxAttempts(maxCallAttempts))
	return &gcsBucketAPI{
		client:      client,
		listTimeout: listBucketsTimeout,
		iamTimeout:  iamPolicyTimeout,
	}
}

// NewGCSBucketAPI returns a BucketAPI backed by a Cloud Storage client that
// authenticates with Application Default Credentials.
func NewGCSBucketAPI(ctx context.Context) (BucketAPI, func() error, error) {
	client, err := storage.NewClient(ctx)
	if err != nil {
		return nil, nil, err
	}
	return newGCSBucketAPI(client), client.Close, nil
}

func (g *gcsBucketAPI) ListBuckets(ctx context.Context, projectID string) ([]*storage.BucketAttrs, error) {
	ctx, cancel := context.WithTimeout(ctx, g.listTimeout)
	defer cancel()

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
	ctx, cancel := context.WithTimeout(ctx, g.iamTimeout)
	defer cancel()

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
