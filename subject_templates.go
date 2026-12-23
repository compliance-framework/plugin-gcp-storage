package main

import "github.com/compliance-framework/agent/runner/proto"

func buildSubjectTemplates() []*proto.SubjectTemplate {
	return []*proto.SubjectTemplate{
		{
			Name:                "gcp-storage-bucket",
			Type:                proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			TitleTemplate:       `GCP Cloud Storage bucket {{ .bucket_name }} in {{ .project_id }}`,
			DescriptionTemplate: `Google Cloud Storage bucket {{ .bucket_name }} in GCP project {{ .project_id }}, location {{ .location }}.`,
			PurposeTemplate:     "Represents a Google Cloud Storage bucket evaluated for storage compliance posture.",
			IdentityLabelKeys:   []string{"provider", "project_id", "bucket_name"},
			SelectorLabels:      selectorLabelsForType("bucket"),
			LabelSchema: labelSchema(
				label("provider", "Cloud provider for the evaluated resource"),
				label("type", "GCP Cloud Storage plugin resource type"),
				label("bucket_name", "Cloud Storage bucket name"),
				label("project_id", "GCP project containing the bucket"),
				label("location", "Cloud Storage location of the bucket"),
				label("resource_name", "Full resource name of the bucket"),
			),
		},
	}
}

// selectorLabelsForType includes the provider because other plugins, such as
// plugin-aws-s3, also use generic types like "bucket".
func selectorLabelsForType(resourceType string) []*proto.SubjectLabelSelector {
	return []*proto.SubjectLabelSelector{
		{
			Key:   "provider",
			Value: "gcp",
		},
		{
			Key:   "type",
			Value: resourceType,
		},
	}
}

func label(key string, description string) *proto.SubjectLabelSchema {
	return &proto.SubjectLabelSchema{
		Key:         key,
		Description: description,
	}
}

func labelSchema(labels ...*proto.SubjectLabelSchema) []*proto.SubjectLabelSchema {
	return labels
}
