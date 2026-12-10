package internal

import (
	"fmt"

	"github.com/compliance-framework/agent/runner/proto"
)

const gcsComponentIdentifier = "common-components/google-cloud-storage"

type BucketEvidenceContext struct {
	Labels     map[string]string
	Components []*proto.Component
	Inventory  []*proto.InventoryItem
	Subjects   []*proto.Subject
}

// BuildBucketEvidenceContext builds the labels, component, inventory item and
// subjects attached to every piece of evidence for one bucket. Extra labels
// from the plugin's policy_labels config are added, but never override the
// bucket's own identity labels.
func BuildBucketEvidenceContext(bucket BucketResource, extraLabels map[string]string) BucketEvidenceContext {
	labels := MergeMaps(extraLabels, map[string]string{
		"provider":      "gcp",
		"type":          "bucket",
		"bucket_name":   bucket.Name,
		"project_id":    bucket.ProjectID,
		"location":      bucket.Location,
		"resource_name": bucket.ResourceName,
	})

	components := []*proto.Component{
		{
			Identifier:  gcsComponentIdentifier,
			Type:        "service",
			Title:       "Google Cloud Storage",
			Description: "Google Cloud Storage provides scalable object storage in Google Cloud.",
			Purpose:     "To provide durable object storage evaluated for storage compliance posture.",
		},
	}

	inventoryID := fmt.Sprintf("gcp-storage/%s/%s", bucket.ProjectID, bucket.Name)
	inventory := []*proto.InventoryItem{
		{
			Identifier:  inventoryID,
			Type:        "object-storage",
			Title:       fmt.Sprintf("Cloud Storage bucket [%s]", bucket.Name),
			Description: fmt.Sprintf("Cloud Storage bucket %s in project %s, location %s.", bucket.Name, bucket.ProjectID, bucket.Location),
			Props: []*proto.Property{
				{Name: "bucket-name", Value: bucket.Name},
				{Name: "project-id", Value: bucket.ProjectID},
				{Name: "location", Value: bucket.Location},
				{Name: "resource-name", Value: bucket.ResourceName},
			},
			ImplementedComponents: []*proto.InventoryItemImplementedComponent{
				{Identifier: gcsComponentIdentifier},
			},
		},
	}

	subjects := []*proto.Subject{
		{
			Type:       proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			Identifier: gcsComponentIdentifier,
		},
		{
			Type:       proto.SubjectType_SUBJECT_TYPE_INVENTORY_ITEM,
			Identifier: inventoryID,
		},
	}

	return BucketEvidenceContext{
		Labels:     labels,
		Components: components,
		Inventory:  inventory,
		Subjects:   subjects,
	}
}

func EvaluateBucketPolicies(deps EvaluationDependencies, policyPaths []string, buckets []BucketDataset, extraLabels map[string]string) ResourceEvaluationErrors {
	return evaluateResources(
		deps,
		policyPaths,
		buckets,
		func(bucket BucketDataset) ResourceEvidenceContext {
			bucketCtx := BuildBucketEvidenceContext(bucket.Bucket, extraLabels)
			return newResourceEvidenceContext(bucketCtx.Labels, bucketCtx.Subjects, bucketCtx.Components, bucketCtx.Inventory)
		},
		func(bucket BucketDataset) (interface{}, error) {
			return BuildBucketPolicyInput(bucket)
		},
		func(bucket BucketDataset, err error) {
			deps.Logger.Error("unable to build bucket policy input", "bucket_name", bucket.Bucket.Name, "project_id", bucket.Bucket.ProjectID, "error", err)
		},
		func(evidences []*proto.Evidence, bucket BucketDataset) {
			PrefixEvidenceTitles(evidences, BucketDisplayName(bucket))
		},
	)
}
