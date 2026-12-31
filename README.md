# GCP Cloud Storage CCF Plugin

This plugin collects read-only Google Cloud Storage bucket configuration, evaluates CCF Rego
policy bundles against it, and sends the resulting evidence back through the CCF agent.

Tracked in BCH-1434.

## Supported resource families

The collector can evaluate policies for:

- Cloud Storage buckets

## How it fits in CCF

The CCF agent starts this binary through HashiCorp go-plugin, passes configuration and policy
paths over gRPC, and receives generated evidence through the runner callback. This repository
does not call the CCF API directly.

During plugin initialisation, the `gcp-storage-bucket` subject template and any risk templates
declared by the configured policy bundles are registered through the agent API helper.

## Default policy bundle mapping

| Repository                  | Behavior | Primary input                       |
| --------------------------- | -------- | ----------------------------------- |
| plugin-gcp-storage-policies | bucket   | input.bucket + input.bucket_context |

Any policy path containing `gcp-storage-policies` is run against every bucket. Set
`policy_behavior` in the agent config to map other bundles to the `bucket` behavior.

## Configuration

| Key             | Description                                                               |
| --------------- | ------------------------------------------------------------------------- |
| `project_ids`   | Comma-separated GCP project IDs whose buckets are collected.              |
| `project_id`    | A single project ID, used when `project_ids` is not set.                  |
| `policy_labels` | JSON object of extra labels added to every piece of evidence (optional). |
| `base_url`      | Address of the Cloud Storage API (optional, `https://storage.googleapis.com`). |

When neither key is set, the plugin falls back to the `GOOGLE_CLOUD_PROJECT` environment variable.
Configure fails if no project can be found.

Credentials come from [Application Default Credentials][adc]: a service account key in
`GOOGLE_APPLICATION_CREDENTIALS`, workload identity, or `gcloud auth application-default login`
for local runs.

`base_url` is for a Private Service Connect endpoint or an emulator. The plugin adds `/storage/v1/` to it, and sends its
access token there, so only name an address that you trust. Its credentials still come from Application Default Credentials.

Any agent-supplied `policy_data` is passed through to Rego as `data.*`.

```yaml
plugins:
  gcp_storage:
    source: ghcr.io/compliance-framework/plugin-gcp-storage:latest
    protocol_version: 2
    config:
      project_ids: "my-prod-project,my-shared-project"
      policy_labels: '{"team":"platform"}'
    policies:
      - ghcr.io/compliance-framework/plugin-gcp-storage-policies:latest
```

## Required permissions

The plugin only reads configuration. Grant its identity these permissions on each project, for
example through a custom role:

- `storage.buckets.list`
- `storage.buckets.get`
- `storage.buckets.getIamPolicy`
- `serviceusage.services.use`, only if the project has [Requester Pays][requester-pays] buckets.
  Reading their IAM policy is billed to the project that contains them.

It never reads object data.

## Data collected

For each bucket in the configured projects, the plugin collects and normalises:

- bucket name, project ID and number, full resource name, location, location type, storage class
  and creation date
- bucket labels
- public access prevention (`enforced` or `inherited`)
- uniform bucket-level access
- IAM policy bindings, including conditional bindings, with any `allUsers` or
  `allAuthenticatedUsers` members and the roles they hold
- default customer-managed encryption key (CMEK)
- object versioning
- retention policy, including whether it is locked
- soft delete retention
- usage and storage logging
- static website configuration

The policy input contains the bucket resource under `input.bucket` and the evaluated context under
`input.bucket_context`. `input.bucket_context.current` is a flat summary, so most policies need
only one field, for example:

```rego
violation contains {"id": "bucket_is_public"} if {
	input.bucket_context.current.is_public
}
```

If listing a project's buckets or reading a bucket's IAM policy fails, the error is logged and
returned, the run is marked as failed, and the other buckets are still evaluated. Failing calls
are retried up to 5 times, for at most 2 minutes per project listing and 30 seconds per bucket.

## Development

```shell
go test ./...   # or: make test
make build      # writes dist/plugin
make integration-test  # runs the built plugin against the emulator
```

`emulator/` answers the part of the Cloud Storage API that the plugin reads, from made-up buckets, so nobody needs a GCP
project to test the plugin. See [emulator/README.md](emulator/README.md).

To run the plugin against a local agent checked out next to this repo, see `make run`.

## Releasing

- Releases come from release-please PRs: merging one tags `vX.Y.Z` and publishes the plugin.
- Release candidates (`vX.Y.Z-rcN`) come from the `cut-prerelease` workflow.

## Related repositories

- [plugin-gcp-storage-policies](https://github.com/compliance-framework/plugin-gcp-storage-policies),
  the Rego policies this plugin evaluates
- [plugin-aws-s3](https://github.com/compliance-framework/plugin-aws-s3), the AWS equivalent

[requester-pays]: https://cloud.google.com/storage/docs/requester-pays
[adc]: https://cloud.google.com/docs/authentication/application-default-credentials
