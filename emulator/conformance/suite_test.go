// Package conformance drives the emulator with the library that cloud.google.com/go/storage makes its calls with. The
// client of the plugin gives its own types back, which cannot be compared with an answer, and has the calls to this one.
package conformance

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"

	emulator "github.com/compliance-framework/plugin-gcp-storage/emulator"
)

func newClient(e conformance.Endpoint) (*storage.Service, error) {
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Transport: e.Transport})
	key, err := os.ReadFile(e.Auth.CredentialsFile)
	if err != nil {
		return nil, err
	}
	config, err := google.JWTConfigFromJSON(key, storage.DevstorageFullControlScope)
	if err != nil {
		return nil, err
	}
	return storage.NewService(ctx, option.WithHTTPClient(config.Client(ctx)), option.WithEndpoint(strings.TrimSuffix(e.URL, "/")+"/storage/v1/"))
}

// query has the parameters that a case gives.
func query(in conformance.Input, names ...string) (options []googleapi.CallOption) {
	for _, name := range names {
		if value := in.Query(name); value != "" {
			options = append(options, googleapi.QueryParameter(name, value))
		}
	}
	return options
}

// refused takes the status 400 for an answer, because cases.yaml lists the requests that lead to it.
func refused(err error) (conformance.Output, error) {
	if e, ok := errors.AsType[*googleapi.Error](err); ok && e.Code == http.StatusBadRequest {
		return conformance.Output{}, nil
	}
	return conformance.Output{}, err
}

var bindings = map[string]conformance.Call[*storage.Service]{
	"storage.buckets.list": func(ctx context.Context, c *storage.Service, in conformance.Input) (conformance.Output, error) {
		out, err := c.Buckets.List(in.Query("project")).Context(ctx).
			Do(query(in, "maxResults", "pageToken", "prefix", "projection", "returnPartialSuccess", "userProject")...)
		if err != nil {
			return refused(err)
		}
		return conformance.Out(out, out.NextPageToken), nil
	},
	"storage.buckets.getIamPolicy": func(ctx context.Context, c *storage.Service, in conformance.Input) (conformance.Output, error) {
		call := c.Buckets.GetIamPolicy(in.Path("bucket")).Context(ctx)
		if version, err := strconv.ParseInt(in.Query("optionsRequestedPolicyVersion"), 10, 64); err == nil {
			call = call.OptionsRequestedPolicyVersion(version)
		}
		out, err := call.Do(query(in, "userProject")...)
		if err != nil {
			return refused(err)
		}
		return conformance.Out(out, ""), nil
	},
}

func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Suite[*storage.Service]{Contract: emulator.Contract, Register: emulator.Register, NewClient: newClient, Bindings: bindings})
}
