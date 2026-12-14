# Changelog

## [Unreleased]

### Changed

- Noted that verifying agent attestations with `gh attestation` needs GitHub
  CLI 2.49.0 or newer.

## [v0.3.0] - 2026-12-14

### Breaking

- ksg refuses an authentication Secret whose `password` is shorter than 16
  bytes. The exposure answers `503` with reason `auth_secret_malformed`, and
  the request log names the rule in a new `detail` field. A short
  `metrics.auth` password stops ksg at startup.
- ksg-agent refuses an `http://` `gateway.url` unless `gateway.allowHTTP: true`
  is set.
- ksg-agent no longer follows redirects. It reports them as errors, because
  following one resent the credentials, possibly over plain HTTP.
- ksg-agent's `{exposure}.etag` state file now also records the target
  configuration. After upgrading, every exposure is installed and its
  `onChangeCommand` run once.

### Added

- ksg-agent targets accept `owner` and `group`, as names or numeric IDs. They
  are applied before the file is renamed into place and are checked before
  every poll like the mode.
- ksg-agent targets can write several keys concatenated (`keys`), such as a
  certificate and key for HAProxy, or an environment file (`env`) of
  `NAME='value'` lines. Values that an env file cannot hold unambiguously are
  refused, not escaped.
- ksg-agent warns when a password file ends with a line break, at startup and
  on a `401`.
- Releases attach a signed build provenance attestation for the agent
  binaries.
- The example manifest includes a NetworkPolicy.

### Changed

- The same key may now be installed by several agent targets.
- The one-shot systemd unit example has the same hardening as the
  long-running one.
- Rewrote the README to state what ksg is and is not, and when to choose a
  vault instead.

### Fixed

- ksg-agent installs changed targets after a restart. Previously, a new key
  or a removed owner was not written until the Secret itself next changed.
- ksg stops serving a Secret when the Kubernetes API answers `401` or `403`.
  Previously, revoking ksg's RBAC left cached values being served until the
  pod restarted.
- The ETag documentation no longer claims that a Secret's UID is known only to
  those who can read the Secret.

## [v0.2.1] - 2026-10-18

### Changed

- Rewrote the README introduction and purpose around a rotated database
  credential example, and stated that no ksg configuration can give clients
  access to the Kubernetes API.

## [v0.2.0] - 2026-09-25

### Breaking

- Replaced `/secrets/{exposure}/{key}` and `/bundles/{exposure}` with
  `GET|HEAD /exposures/{name}`. No compatibility routes remain.
- Gateway configuration now uses `exposures` with required explicit `keys`.
  Removed `secrets`, `includeKeys`, `excludeKeys`, and authentication
  `type` fields.
- Agent configuration now has one `exposures` list containing authentication,
  polling, `targets`, and the change command. Removed the credential registry,
  `bundles`, `files`, `credentialsFile`, and `passwordEnv`.
- Renamed `-bundle` to `-exposure`. Agent metric labels now use `exposure`,
  and `bundle_healthy` is now `exposure_healthy`.

### Changed

- Fetching an exposure returns every configured key as one atomic JSON
  snapshot. Clients cannot request a subset.
- ksg-agent fetches the complete exposure and writes only configured targets.
  Exposure names now identify polling, logs, metrics, and state files.
- Password-file contents are now used exactly as stored, without removing a
  trailing line ending.
- Updated all guides, references, tests, manifests, and examples for the new
  exposure/target model.
- Fixed a flaky metrics test and duplicate CI runs after pull-request merges.

## [v0.1.0] - 2026-09-24

Initial release of ksg and ksg-agent, including authenticated Secret delivery,
atomic host-file synchronization, Kubernetes watches and RBAC, TLS, Prometheus
metrics, systemd examples, CI, and versioned release artifacts.

[Unreleased]: https://github.com/kabsdk/kube-secret-gateway/compare/v0.3.0...HEAD
[v0.3.0]: https://github.com/kabsdk/kube-secret-gateway/compare/v0.2.1...v0.3.0
[v0.2.1]: https://github.com/kabsdk/kube-secret-gateway/compare/v0.2.0...v0.2.1
[v0.2.0]: https://github.com/kabsdk/kube-secret-gateway/compare/v0.1.0...v0.2.0
[v0.1.0]: https://github.com/kabsdk/kube-secret-gateway/releases/tag/v0.1.0
