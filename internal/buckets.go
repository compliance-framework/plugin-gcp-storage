package internal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"cloud.google.com/go/storage"
	"github.com/hashicorp/go-hclog"
)

// Public principals in GCP IAM. A binding to either makes the bucket public.
const (
	memberAllUsers              = "allUsers"
	memberAllAuthenticatedUsers = "allAuthenticatedUsers"
)

type BucketResource struct {
	Name          string `json:"name"`
	ProjectID     string `json:"project_id"`
	ProjectNumber string `json:"project_number,omitempty"`
	ResourceName  string `json:"resource_name"`
	Location      string `json:"location"`
	LocationType  string `json:"location_type,omitempty"`
	StorageClass  string `json:"storage_class,omitempty"`
	CreationDate  string `json:"creation_date,omitempty"`
}

type BucketDataset struct {
	Bucket  BucketResource      `json:"bucket"`
	Context BucketPolicyContext `json:"bucket_context"`
}

type BucketPolicyContext struct {
	Current                  BucketCurrent                  `json:"current"`
	Labels                   map[string]string              `json:"labels,omitempty"`
	PublicAccessPrevention   string                         `json:"public_access_prevention"`
	UniformBucketLevelAccess BucketUniformBucketLevelAccess `json:"uniform_bucket_level_access"`
	IAM                      BucketIAM                      `json:"iam"`
	Encryption               BucketEncryption               `json:"encryption"`
	Versioning               BucketVersioning               `json:"versioning"`
	RetentionPolicy          BucketRetentionPolicy          `json:"retention_policy"`
	SoftDelete               BucketSoftDelete               `json:"soft_delete"`
	Logging                  BucketLogging                  `json:"logging"`
	Website                  BucketWebsite                  `json:"website"`
}

// BucketCurrent is a flat summary of the bucket's posture, so policies can
// check a single boolean or number instead of walking the raw configuration.
type BucketCurrent struct {
	BucketName                      string `json:"bucket_name"`
	ProjectID                       string `json:"project_id"`
	Location                        string `json:"location"`
	LabelsPresent                   bool   `json:"labels_present"`
	IsPublic                        bool   `json:"is_public"`
	PublicAccessPreventionEnforced  bool   `json:"public_access_prevention_enforced"`
	UniformBucketLevelAccessEnabled bool   `json:"uniform_bucket_level_access_enabled"`
	UsesCMEK                        bool   `json:"uses_cmek"`
	IsVersioned                     bool   `json:"is_versioned"`
	RetentionPolicyEnabled          bool   `json:"retention_policy_enabled"`
	RetentionPolicyLocked           bool   `json:"retention_policy_locked"`
	RetentionPeriodDays             int    `json:"retention_period_days"`
	SoftDeleteEnabled               bool   `json:"soft_delete_enabled"`
	SoftDeleteRetentionDays         int    `json:"soft_delete_retention_days"`
	LoggingEnabled                  bool   `json:"logging_enabled"`
	WebsiteConfigured               bool   `json:"website_configured"`
}

type BucketUniformBucketLevelAccess struct {
	Enabled    bool   `json:"enabled"`
	LockedTime string `json:"locked_time,omitempty"`
}

type BucketIAM struct {
	Bindings      []IAMBinding `json:"bindings,omitempty"`
	PublicMembers []string     `json:"public_members,omitempty"`
	PublicRoles   []string     `json:"public_roles,omitempty"`
}

type BucketEncryption struct {
	DefaultKMSKeyName string `json:"default_kms_key_name,omitempty"`
}

type BucketVersioning struct {
	Enabled bool `json:"enabled"`
}

type BucketRetentionPolicy struct {
	RetentionPeriodSeconds int64  `json:"retention_period_seconds,omitempty"`
	EffectiveTime          string `json:"effective_time,omitempty"`
	IsLocked               bool   `json:"is_locked"`
}

type BucketSoftDelete struct {
	RetentionDurationSeconds int64  `json:"retention_duration_seconds,omitempty"`
	EffectiveTime            string `json:"effective_time,omitempty"`
}

type BucketLogging struct {
	LogBucket       string `json:"log_bucket,omitempty"`
	LogObjectPrefix string `json:"log_object_prefix,omitempty"`
}

type BucketWebsite struct {
	MainPageSuffix string `json:"main_page_suffix,omitempty"`
	NotFoundPage   string `json:"not_found_page,omitempty"`
}

// CollectBucketDatasets lists every bucket in each project and reads its IAM
// policy. A failure for one project or bucket is logged and returned joined
// with the others; the remaining buckets are still collected, including any
// listed before a project's listing failed.
func CollectBucketDatasets(ctx context.Context, logger hclog.Logger, api BucketAPI, projectIDs []string) ([]BucketDataset, error) {
	datasets := make([]BucketDataset, 0)
	var accumulatedErrors error

	for _, projectID := range projectIDs {
		buckets, err := api.ListBuckets(ctx, projectID)
		if err != nil {
			logger.Error("unable to list buckets", "project_id", projectID, "error", err)
			accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("list buckets in project %s: %w", projectID, err))
		}

		for _, attrs := range buckets {
			if attrs == nil || attrs.Name == "" {
				continue
			}

			bindings, err := api.BucketIAMBindings(ctx, projectID, attrs)
			if err != nil {
				logger.Error("unable to read bucket IAM policy", "project_id", projectID, "bucket_name", attrs.Name, "error", err)
				accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("read IAM policy for bucket %s: %w", attrs.Name, err))
				continue
			}

			datasets = append(datasets, BucketDatasetFromAttrs(projectID, attrs, bindings))
		}
	}

	return datasets, accumulatedErrors
}

// BucketDatasetFromAttrs converts the Cloud Storage view of a bucket into the
// policy input. It makes no API calls.
func BucketDatasetFromAttrs(projectID string, attrs *storage.BucketAttrs, bindings []IAMBinding) BucketDataset {
	location := strings.ToLower(attrs.Location)

	iam := bucketIAM(bindings)
	encryption := BucketEncryption{}
	if attrs.Encryption != nil {
		encryption.DefaultKMSKeyName = attrs.Encryption.DefaultKMSKeyName
	}
	retention := BucketRetentionPolicy{}
	if attrs.RetentionPolicy != nil {
		retention = BucketRetentionPolicy{
			RetentionPeriodSeconds: int64(attrs.RetentionPolicy.RetentionPeriod / time.Second),
			EffectiveTime:          formatTime(attrs.RetentionPolicy.EffectiveTime),
			IsLocked:               attrs.RetentionPolicy.IsLocked,
		}
	}
	softDelete := BucketSoftDelete{}
	if attrs.SoftDeletePolicy != nil {
		softDelete = BucketSoftDelete{
			RetentionDurationSeconds: int64(attrs.SoftDeletePolicy.RetentionDuration / time.Second),
			EffectiveTime:            formatTime(attrs.SoftDeletePolicy.EffectiveTime),
		}
	}
	logging := BucketLogging{}
	if attrs.Logging != nil {
		logging = BucketLogging{
			LogBucket:       attrs.Logging.LogBucket,
			LogObjectPrefix: attrs.Logging.LogObjectPrefix,
		}
	}
	website := BucketWebsite{}
	if attrs.Website != nil {
		website = BucketWebsite{
			MainPageSuffix: attrs.Website.MainPageSuffix,
			NotFoundPage:   attrs.Website.NotFoundPage,
		}
	}
	publicAccessPrevention := attrs.PublicAccessPrevention.String()

	current := BucketCurrent{
		BucketName:                      attrs.Name,
		ProjectID:                       projectID,
		Location:                        location,
		LabelsPresent:                   len(attrs.Labels) > 0,
		IsPublic:                        len(iam.PublicMembers) > 0,
		PublicAccessPreventionEnforced:  attrs.PublicAccessPrevention == storage.PublicAccessPreventionEnforced,
		UniformBucketLevelAccessEnabled: attrs.UniformBucketLevelAccess.Enabled,
		UsesCMEK:                        strings.TrimSpace(encryption.DefaultKMSKeyName) != "",
		IsVersioned:                     attrs.VersioningEnabled,
		RetentionPolicyEnabled:          retention.RetentionPeriodSeconds > 0,
		RetentionPolicyLocked:           retention.IsLocked,
		RetentionPeriodDays:             secondsToDays(retention.RetentionPeriodSeconds),
		SoftDeleteEnabled:               softDelete.RetentionDurationSeconds > 0,
		SoftDeleteRetentionDays:         secondsToDays(softDelete.RetentionDurationSeconds),
		LoggingEnabled:                  strings.TrimSpace(logging.LogBucket) != "",
		WebsiteConfigured:               website.MainPageSuffix != "" || website.NotFoundPage != "",
	}

	projectNumber := ""
	if attrs.ProjectNumber != 0 {
		projectNumber = fmt.Sprintf("%d", attrs.ProjectNumber)
	}

	return BucketDataset{
		Bucket: BucketResource{
			Name:          attrs.Name,
			ProjectID:     projectID,
			ProjectNumber: projectNumber,
			ResourceName:  BucketResourceName(attrs.Name),
			Location:      location,
			LocationType:  attrs.LocationType,
			StorageClass:  attrs.StorageClass,
			CreationDate:  formatTime(attrs.Created),
		},
		Context: BucketPolicyContext{
			Current:                current,
			Labels:                 attrs.Labels,
			PublicAccessPrevention: publicAccessPrevention,
			UniformBucketLevelAccess: BucketUniformBucketLevelAccess{
				Enabled:    attrs.UniformBucketLevelAccess.Enabled,
				LockedTime: formatTime(attrs.UniformBucketLevelAccess.LockedTime),
			},
			IAM:             iam,
			Encryption:      encryption,
			Versioning:      BucketVersioning{Enabled: attrs.VersioningEnabled},
			RetentionPolicy: retention,
			SoftDelete:      softDelete,
			Logging:         logging,
			Website:         website,
		},
	}
}

// BucketResourceName is the bucket's full resource name, as used by Cloud
// Asset Inventory.
func BucketResourceName(bucketName string) string {
	return "//storage.googleapis.com/" + bucketName
}

func BuildBucketPolicyInput(bucket BucketDataset) (map[string]interface{}, error) {
	bucketValue, err := toInterfaceMap(bucket.Bucket)
	if err != nil {
		return nil, err
	}

	contextValue, err := toInterfaceMap(bucket.Context)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"bucket":         bucketValue,
		"bucket_context": contextValue,
	}, nil
}

func BucketDisplayName(bucket BucketDataset) string {
	return bucket.Bucket.Name
}

func bucketIAM(bindings []IAMBinding) BucketIAM {
	result := BucketIAM{Bindings: bindings}
	for _, binding := range bindings {
		for _, member := range binding.Members {
			if member != memberAllUsers && member != memberAllAuthenticatedUsers {
				continue
			}
			if !slices.Contains(result.PublicMembers, member) {
				result.PublicMembers = append(result.PublicMembers, member)
			}
			if !slices.Contains(result.PublicRoles, binding.Role) {
				result.PublicRoles = append(result.PublicRoles, binding.Role)
			}
		}
	}
	slices.Sort(result.PublicMembers)
	slices.Sort(result.PublicRoles)
	return result
}

func toInterfaceMap(value interface{}) (map[string]interface{}, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoded := make(map[string]interface{})
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, err
	}
	return decoded, nil
}

func formatTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}

func secondsToDays(seconds int64) int {
	return int(seconds / int64((24 * time.Hour).Seconds()))
}
