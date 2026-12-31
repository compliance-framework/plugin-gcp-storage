# Cloud Storage API emulator

A small server that answers the calls this plugin makes to the JSON API of Google Cloud Storage, from made-up projects and
buckets. It is meant for testing the plugin without a GCP project or a real service account.

It is written with the kit of the CCF plugin harness
([ccf-plugin-harness](https://github.com/compliance-framework/ccf-plugin-harness)), at the version in `go.mod`. It is a Go
module of its own, so the plugin's build and tests do not include it.

## Running and checking it

At the root of the repo:

```shell
make emulator-run          # start it on a port of this machine
make emulator-conformance  # check its answers against the specification
make integration-test      # run the plugin against it
```

The CI job `ci / emulator` runs all of this. `ci / policies` runs the plugin and this emulator with the scenarios of
[plugin-gcp-storage-policies](https://github.com/compliance-framework/plugin-gcp-storage-policies). To do the same with a
checkout of that repo beside this one:

```shell
go -C emulator tool harness policy test --repo "$PWD/../plugin-gcp-storage-policies" --plugin "$PWD"
```

## The specification

Google publishes a discovery document for this API, and no OpenAPI file. `spec/rest.json` is a part of the OpenAPI file that
[APIs.guru](https://github.com/APIs-guru/openapi-directory) made from it, under CC-BY-3.0: see `spec/NOTICE`. It is older than
[Google's documentation](https://docs.cloud.google.com/storage/docs/json_api/v1), so a call with a newer parameter, or an answer
with a newer field, fails the tests. `returnPartialSuccess`, which the client library always sends, is added in `harness.yaml`.

## Layout

| Path | What it is |
|---|---|
| `handlers/` | The code that answers each operation |
| `harness.yaml` | Addresses, how clients sign in, the pages, and which objects the emulator stores |
| `scenarios/` | The data and faults that the emulator can start with. The others extend `baseline.yaml` |
| `conformance/` | Checks of the answers, with the library that the plugin's client library makes its calls with |
| `scope.json`, `spec/`, `spec.lock` | **Generated, do not edit.** The operations to cover, the specification with its licence, and checksums |
| `../integration/` | Tests that run the built plugin against the emulator |
| `../e2e/` | The plugin's configuration for the harness, and `check.sh collect OUT`, which says whether the plugin reads every list to its end |

## Scenarios

| Scenario | What it plays |
|---|---|
| `baseline` | Three projects, one of them empty. `audit-logs` has the label `log_archive`, and `partner-exchange` is a Requester Pays bucket |
| `many` | A project has more buckets than the 200 that fit on one page |
| `iam-refused` | The IAM policy of one bucket may not be read |
| `project-refused`, `second-page-refused` | The buckets of one project may not be listed, or only the first page of them |
| `token-revoked`, `rate-limited`, `server-error` | Every call is refused, comes too soon, or fails at Google's side |
| `rate-limited-once` | One call comes too soon, and is answered when it is made again |

## Known differences from Google

- **Fields that the specification lacks** are never in an answer, such as `generation`, `ipFilter` and `unreachable`.
- **Errors that are played as a fault** have no `error` object. Those of the handlers have the form that Google documents. The
  specification has none, so nothing checks either.
- **`maxResults=0`** is refused with 400. Google does not say what it does.
- **An IAM policy with a condition** that is asked for in a version below 3 gives 400. Google says that the request fails, and
  not with which status.
- **A project** is known by its id only, and not by its number.
- **Requester Pays:** Google lets an owner of the project leave `userProject` out. The emulator always wants it, and does not
  look at which project it names.
- **Permissions** are not kept: the service account may read everything, but for what a scenario refuses.
