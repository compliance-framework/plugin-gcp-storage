// Package handlers answers the operations that plugin-gcp-storage needs.
package handlers

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func Register(s *kit.Server) {
	s.Handle("storage.buckets.list", listBuckets)
	s.Handle("storage.buckets.getIamPolicy", getIAMPolicy)
}

// listBuckets has the buckets of one project, in the order of their names.
func listBuckets(r *kit.Request) (*kit.Response, error) {
	project := r.Query.Get("project")
	if _, ok := r.Store.Get("project", project); !ok {
		return refuse(http.StatusForbidden, "forbidden", "Forbidden"), nil // Google does not tell a missing project from a closed one
	}
	full := r.Query.Get("projection") == "full"
	buckets := []kit.Object{}
	for _, bucket := range r.Store.List("bucket", project) {
		if !strings.HasPrefix(fmt.Sprint(bucket["name"]), r.Query.Get("prefix")) {
			continue
		}
		if !full {
			for _, field := range []string{"owner", "acl", "defaultObjectAcl"} {
				delete(bucket, field)
			}
		}
		buckets = append(buckets, bucket)
	}
	slices.SortFunc(buckets, func(a, b kit.Object) int { return strings.Compare(fmt.Sprint(a["name"]), fmt.Sprint(b["name"])) })

	most := 1000
	if full {
		most = 200
	}
	if r.Query.Get("maxResults") == "0" {
		return refuse(http.StatusBadRequest, "invalidParameter", "Invalid value for maxResults."), nil
	}
	if size, err := strconv.Atoi(r.Query.Get("maxResults")); err != nil || size > most {
		r.Query.Set("maxResults", strconv.Itoa(most))
	}
	return kit.List(r, "/items", buckets, func(body kit.Object, _ int) {
		body["kind"] = "storage#buckets"
		if len(buckets) == 0 {
			delete(body, "items")
		}
	})
}

func getIAMPolicy(r *kit.Request) (*kit.Response, error) {
	name := r.Path["bucket"]
	policy, ok := r.Store.Get("policy", "projects/_/buckets/"+name)
	bucket := bucketNamed(r, name)
	if !ok || bucket == nil {
		return refuse(http.StatusNotFound, "notFound", "The specified bucket does not exist."), nil
	}
	billing, _ := bucket["billing"].(map[string]any)
	if billing["requesterPays"] == true && r.Query.Get("userProject") == "" {
		return refuse(http.StatusBadRequest, "userProjectMissing", "Bucket is a requester pays bucket but no user project provided."), nil
	}
	if version, _ := strconv.Atoi(r.Query.Get("optionsRequestedPolicyVersion")); version < 3 && hasCondition(policy) {
		return refuse(http.StatusBadRequest, "badRequest", "Requested policy version is too old for the conditions of this policy."), nil
	}
	return kit.JSON(http.StatusOK, policy), nil
}

// bucketNamed finds a bucket in any project: all buckets share one namespace.
func bucketNamed(r *kit.Request, name string) kit.Object {
	for _, project := range r.Store.List("project", "") {
		if bucket, ok := r.Store.Get("bucket", fmt.Sprint(project["id"], "/", name)); ok {
			return bucket
		}
	}
	return nil
}

func hasCondition(policy kit.Object) bool {
	bindings, _ := policy["bindings"].([]any)
	return slices.ContainsFunc(bindings, func(b any) bool {
		binding, _ := b.(map[string]any)
		return binding["condition"] != nil
	})
}
