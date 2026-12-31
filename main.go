package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/compliance-framework/agent/runner"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/compliance-framework/plugin-gcp-storage/internal"
	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
)

type CompliancePlugin struct {
	logger     hclog.Logger
	config     *internal.PluginConfig
	policyData map[string]interface{}
	// newBucketAPI creates the Cloud Storage client. Tests replace it with a fake.
	newBucketAPI func(ctx context.Context, baseURL string) (internal.BucketAPI, func() error, error)
}

const defaultEvalTimeout = 10 * time.Minute

// defaultPolicyBundle maps policy paths to the bucket behavior when the agent
// config does not set policy_behavior. The agent matches it as a substring of
// each policy path, so it covers both the OCI reference
// (ghcr.io/compliance-framework/plugin-gcp-storage-policies:...) and a local
// checkout of that repo.
const defaultPolicyBundle = "gcp-storage-policies"

func newEvalContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), defaultEvalTimeout)
}

// Configure stores the plugin config and the agent-supplied policy data.
// policy_data is passed to every policy as data.<key>.
func (l *CompliancePlugin) Configure(req *proto.ConfigureRequest) (*proto.ConfigureResponse, error) {
	parsedConfig, err := internal.ParseConfig(req.GetConfig())
	if err != nil {
		return nil, err
	}
	l.config = parsedConfig

	if req.GetPolicyData() != nil {
		l.policyData = req.GetPolicyData().AsMap()
	} else {
		l.policyData = nil
	}

	return &proto.ConfigureResponse{}, nil
}

// Init registers the bucket subject template, plus any risk templates the
// policy bundles declare.
func (l *CompliancePlugin) Init(req *proto.InitRequest, apiHelper runner.ApiHelper) (*proto.InitResponse, error) {
	ctx := context.Background()
	return runner.InitWithSubjectsAndRisksFromPolicies(ctx, l.logger, req, apiHelper, buildSubjectTemplates())
}

// Eval collects every bucket in the configured projects, runs the bucket
// policies against each one and sends the evidence to the API.
func (l *CompliancePlugin) Eval(request *proto.EvalRequest, apiHelper runner.ApiHelper) (*proto.EvalResponse, error) {
	if request == nil {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, fmt.Errorf("eval request is nil")
	}
	if l.config == nil {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, fmt.Errorf("plugin is not configured")
	}

	ctx, cancel := newEvalContext()
	defer cancel()

	evalStatus := proto.ExecutionStatus_SUCCESS
	var accumulatedErrors error

	policyEval := request.WithDefaultPolicyBehavior(map[string][]string{
		defaultPolicyBundle: {"bucket"},
	})
	policyPathsByBehavior := buildPolicyPathsByBehavior(policyEval)
	requiredDatasets := buildRequiredDatasets(policyPathsByBehavior)

	if !requiredDatasets["buckets"] {
		return &proto.EvalResponse{Status: evalStatus}, nil
	}

	newBucketAPI := l.newBucketAPI
	if newBucketAPI == nil {
		newBucketAPI = internal.NewGCSBucketAPI
	}
	bucketAPI, closeClient, err := newBucketAPI(ctx, l.config.BaseURL)
	if err != nil {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, fmt.Errorf("failed to create Cloud Storage client: %w", err)
	}
	defer func() {
		if closeClient == nil {
			return
		}
		if err := closeClient(); err != nil {
			l.logger.Warn("failed to close Cloud Storage client", "error", err)
		}
	}()

	buckets, err := internal.CollectBucketDatasets(ctx, l.logger, bucketAPI, l.config.ProjectIDs)
	if err != nil {
		evalStatus = proto.ExecutionStatus_FAILURE
		accumulatedErrors = errors.Join(accumulatedErrors, err)
	}

	deps := internal.EvaluationDependencies{
		Context:    ctx,
		Logger:     l.logger,
		ApiHelper:  apiHelper,
		Actors:     originActors(),
		PolicyData: l.policyData,
	}

	if bucketPolicyPaths := policyPathsByBehavior["bucket"]; len(bucketPolicyPaths) > 0 {
		result := internal.EvaluateBucketPolicies(deps, bucketPolicyPaths, buckets, l.config.PolicyLabels)
		if fatal := applyResourceEvaluationErrors(result, &evalStatus, &accumulatedErrors); fatal != nil {
			return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, errors.Join(accumulatedErrors, fatal)
		}
	}

	return &proto.EvalResponse{Status: evalStatus}, accumulatedErrors
}

func originActors() []*proto.OriginActor {
	return []*proto.OriginActor{
		{
			Title: "The Continuous Compliance Framework",
			Type:  "assessment-platform",
			Links: []*proto.Link{
				{
					Href: "https://compliance-framework.github.io/docs/",
					Rel:  internal.StringAddressed("reference"),
					Text: internal.StringAddressed("The Continuous Compliance Framework"),
				},
			},
		},
		{
			Title: "Continuous Compliance Framework - GCP Cloud Storage Plugin",
			Type:  "tool",
			Links: []*proto.Link{
				{
					Href: "https://github.com/compliance-framework/plugin-gcp-storage",
					Rel:  internal.StringAddressed("reference"),
					Text: internal.StringAddressed("The Continuous Compliance Framework GCP Cloud Storage Plugin"),
				},
			},
		},
	}
}

// applyResourceEvaluationErrors marks the run as failed if any resource could
// not be fully evaluated, and returns the error that should stop the run, if any.
func applyResourceEvaluationErrors(result internal.ResourceEvaluationErrors, evalStatus *proto.ExecutionStatus, accumulatedErrors *error) error {
	if result.NonFatal != nil {
		*accumulatedErrors = errors.Join(*accumulatedErrors, result.NonFatal)
		*evalStatus = proto.ExecutionStatus_FAILURE
	}
	return result.Fatal
}

func supportedPolicyBehaviors() []string {
	return []string{"bucket"}
}

func buildPolicyPathsByBehavior(request *proto.EvalRequest) map[string][]string {
	policyPathsByBehavior := make(map[string][]string)
	for _, behavior := range supportedPolicyBehaviors() {
		policyPaths := request.PolicyPathsForBehavior(behavior)
		if len(policyPaths) > 0 {
			policyPathsByBehavior[behavior] = policyPaths
		}
	}
	return policyPathsByBehavior
}

func buildRequiredDatasets(policyPathsByBehavior map[string][]string) map[string]bool {
	requiredDatasets := make(map[string]bool)
	for behavior, policyPaths := range policyPathsByBehavior {
		if len(policyPaths) == 0 {
			continue
		}
		switch behavior {
		case "bucket":
			requiredDatasets["buckets"] = true
		}
	}
	return requiredDatasets
}

func main() {
	logger := hclog.New(&hclog.LoggerOptions{
		Level:      hclog.Debug,
		JSONFormat: true,
	})

	compliancePluginObj := &CompliancePlugin{
		logger: logger,
	}
	logger.Debug("Initiating GCP Cloud Storage plugin")

	goplugin.Serve(&goplugin.ServeConfig{
		HandshakeConfig: runner.HandshakeConfig,
		Plugins: map[string]goplugin.Plugin{
			"runner": &runner.RunnerV2GRPCPlugin{
				Impl: compliancePluginObj,
			},
		},
		GRPCServer: goplugin.DefaultGRPCServer,
	})
}
