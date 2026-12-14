# kube-secret-gateway-agent

ksg-agent is the host-side component of the Kube Secret Gateway stack. It
fetches exposures from ksg, installs selected values as local files with the
owner, group and mode you configure, and can reload a service or run an
arbitrary command after those files change.

```text
Kubernetes Secret -> Exposure -> Local targets
```

Each request fetches the complete exposure as one atomic snapshot. The
configured targets decide which returned keys are written locally; extra keys
are ignored. Target selection is not an authorization boundary because
ksg-agent already received every key in the exposure - it is simply a way to discard unwanted keys from an exposure.

Create another server exposure when a client needs different keys,
credentials, permissions, polling behavior, or reload behavior. Multiple
exposures may reference the same Kubernetes Secret.

## What ksg-agent does

For each configured exposure, ksg-agent:

1. Polls `GET /exposures/{name}` using the exposure's Basic Auth credentials.
2. Sends the last completed ETag so unchanged polling returns `304 Not Modified` without transferring values.
3. Checks that every key the targets need is present and renders every file
   before changing any of them.
4. Writes and flushes temporary files, gives them their owner, group and mode,
   then atomically replaces each target.
5. Updates the exposure stamp and optionally runs `onChangeCommand`.
6. Records the new ETag only after the entire synchronization succeeds.

## Install

Download the binary for a published version, verify it against the release
checksums, and install it. For example, on Linux AMD64:

```sh
# Example release; replace this with the version you want to install.
version=v0.3.0
asset="kube-secret-gateway-agent-${version}-linux-amd64"
base="https://github.com/kabsdk/kube-secret-gateway/releases/download/${version}"

curl --fail --location --remote-name "${base}/${asset}"
curl --fail --location --remote-name "${base}/SHA256SUMS"
grep " ${asset}$" SHA256SUMS | sha256sum --check
sudo install -m 0755 "$asset" /usr/local/bin/kube-secret-gateway-agent
```

The checksum only proves that the download matches the release page.
Releases from v0.3.0 on also carry a signed build provenance attestation,
which proves the binary was built by this repository's release workflow:

```sh
gh attestation verify "$asset" --repo kabsdk/kube-secret-gateway
```

`gh attestation` needs GitHub CLI 2.49.0 or newer. Some distribution packages
are older; install a current release from <https://cli.github.com> if the
command is missing.

ARM64 hosts use the corresponding `linux-arm64` asset.

Install the example configuration and systemd service:

```sh
sudo install -d -m 0700 /etc/kube-secret-gateway-agent
sudo install -m 0600 examples/config.yaml \
  /etc/kube-secret-gateway-agent/config.yaml
sudo install -m 0644 examples/kube-secret-gateway-agent.service \
  /etc/systemd/system/kube-secret-gateway-agent.service
```

Edit the configuration, create its password files, and validate it locally:

```sh
sudo /usr/local/bin/kube-secret-gateway-agent -check
sudo systemctl daemon-reload
sudo systemctl enable --now kube-secret-gateway-agent
```

`-check` reads configuration and credentials but does not contact ksg.

## Configuration

The default configuration file is
`/etc/kube-secret-gateway-agent/config.yaml`. Unknown fields and invalid
combinations are rejected at startup.

```yaml
gateway:
  url: https://gateway.example.com
  caFile: /etc/kube-secret-gateway-agent/gateway-ca.crt
  timeout: 30s

metrics:
  listenAddress: 0.0.0.0:9091

exposures:
  - name: my-cert
    auth:
      username: fetcher
      passwordFile: /etc/kube-secret-gateway-agent/my-cert.password
    interval: 24h
    targets:
      - key: tls.crt
        path: /etc/ssl/nginx/tls.crt
        mode: "0644"
      - key: tls.key
        path: /etc/ssl/nginx/tls.key
        group: www-data
        mode: "0640"
    onChangeCommand: [systemctl, reload, nginx]
```

Configuration is read at startup. Restart ksg-agent after changing it. A
changed target, such as a new `env` variable or a removed `owner`, is
installed at the next poll even if the Secret has not changed.
Password files are read before every request and can be rotated without a
restart.

### ksg connection

| Field       | Required | Meaning                                                               |
| ----------- | -------- | --------------------------------------------------------------------- |
| `url`       | yes      | Base URL of ksg's delivery listener. A path prefix is allowed.        |
| `caFile`    | no       | PEM CA used instead of the system trust store.                        |
| `timeout`   | no       | Request timeout from `1s` to `10m`; default `30s`.                    |
| `allowHTTP` | no       | Accept an `http://` URL. Default `false`.                              |

An `http://` URL is refused unless `allowHTTP: true` is set, because plain
HTTP sends the password and the Secret values unencrypted. Set it only when
the connection never leaves an already encrypted, trusted network.

When `caFile` is set, it replaces rather than extends the system trust store.
It is read at startup, so restart ksg-agent after replacing it.

ksg never redirects, so ksg-agent never follows a redirect: following one
would send the credentials again, possibly to another scheme or host. A
redirect is reported as an error that names its target.

### Metrics listener

| Field           | Required | Meaning                                                              |
| --------------- | -------- | -------------------------------------------------------------------- |
| `listenAddress` | no       | Prometheus listener used in continuous mode; default `0.0.0.0:9091`. |

The default accepts connections on every IPv4 interface. Restrict port 9091
with the host firewall, or bind to `127.0.0.1:9091` when scraping through a
local collector. One-shot runs do not open the listener.

### Exposures

| Field             | Required | Meaning                                                                 |
| ----------------- | -------- | ----------------------------------------------------------------------- |
| `name`            | yes      | Exact server exposure name and stable local identity.                   |
| `auth.username`   | yes      | Non-empty Basic Auth username.                                          |
| `auth.passwordFile` | yes    | Absolute path to a file containing only the password.                   |
| `interval`        | no       | Poll interval from `10s` to `168h`; default `5m`.                      |
| `targets`         | yes      | One or more keys and their local destinations.                          |
| `onChangeCommand` | no       | Command and arguments run after all targets change.                     |

Exposure names use Kubernetes DNS-subdomain syntax and must be unique. The
name is used in request paths, logs, metrics, one-shot selection, and the state filenames
`{exposure}.etag` and `{exposure}.stamp`.

The password file is read immediately before each request. Credentials are
never placed in URLs, command-line arguments, logs, metrics, or the
environment.

The file's contents are the password, byte for byte, including any trailing
line break. `echo secret > file` therefore stores a password that ends in a
newline. Write it with `printf '%s' "$password" > file` instead. ksg-agent
warns at startup when a password file ends with a line break, and mentions it
again if ksg answers `401`.

### Targets

| Field   | Required  | Meaning                                                              |
| ------- | --------- | -------------------------------------------------------------------- |
| `key`   | one of    | Write the value of this key exactly as served.                       |
| `keys`  | one of    | Write the values of these keys concatenated in order.                |
| `env`   | one of    | Write `NAME='value'` lines, mapping variable names to keys.          |
| `path`  | yes       | Absolute destination filename.                                       |
| `mode`  | no        | File mode written as an octal string; default `0600`.                |
| `owner` | no        | User name or numeric UID; default the agent's own user.              |
| `group` | no        | Group name or numeric GID; default the agent's own group.            |

Each target sets exactly one of `key`, `keys` and `env`. An exposure must have
at least one target. Destination paths must be unique across the complete
configuration; paths are lexically normalized before this check. The same
key may be written by several targets.

There is no template language. These three formats cover the common cases,
and anything else belongs in your `onChangeCommand`.

#### Concatenated values

`keys` writes the values one after another, adding a newline after any value
that does not already end with one, so PEM blocks never run together. This
produces the combined certificate and key file HAProxy expects:

```yaml
targets:
  - keys: [tls.crt, tls.key]
    path: /etc/haproxy/certs/example.pem
```

#### Environment files

`env` writes one `NAME='value'` line per variable, sorted by name:

```yaml
targets:
  - env:
      POSTGRES_USER: username
      POSTGRES_PASSWORD: password
    path: /opt/reporting/.env
```

Single-quoted values are read literally by Docker Compose (`.env` and
`env_file`), systemd's `EnvironmentFile=` and POSIX shells, including `$`,
spaces, `#` and double quotes. `docker run --env-file` is the exception: it
keeps the quotes as part of the value.

A value is refused, never escaped, when it contains a single quote, a
backslash, a line break or NUL, or is not valid UTF-8. These parsers disagree
about how to read such values. In that case the synchronization fails before
any file changes, and the error names the key but never the value. Deliver
such a value as its own file with `key:` instead; Compose and many images can
read a secret from a file, for example through a `*_FILE` variable.

#### Ownership

`owner` and `group` are applied to the temporary file before it is renamed
into place, so the service never sees the new file with the wrong owner. This
is how a non-root service reads a private key without the key being
world-readable:

```yaml
targets:
  - key: tls.key
    path: /etc/haproxy/tls.key
    group: haproxy
    mode: "0640"
```

Names are resolved at startup from `/etc/passwd` and `/etc/group`. Release
binaries are static, so names that come only from LDAP or another directory
service are not found. Use numeric IDs for those. Giving a file to another
user needs root or `CAP_CHOWN`; without it, the synchronization fails and no
file is changed.

Like the mode, the owner and group are checked before every poll. If either
was changed on disk, the complete exposure is installed again.

`onChangeCommand` is executed directly without a shell. If it fails, the
files remain installed and the exposure is retried at its next interval. The
timeout is controlled by `-command-timeout` and defaults to two minutes.

## Running

Without `-once`, ksg-agent polls each exposure on its own interval. A failure
in one exposure does not stop the others.

Use `-once` when systemd or cron owns the schedule. Exposure intervals are
ignored in one-shot mode. Use `-exposure` to select one or more configured
exposures:

```sh
kube-secret-gateway-agent -once -exposure my-cert,app-token
```

The example `kube-secret-gateway-agent-once.service` and `.timer` files show
the systemd setup.

### Reloading services

The simplest option is to configure the reload directly:

```yaml
onChangeCommand: [systemctl, reload, nginx]
```

To keep service control separate from ksg-agent, omit `onChangeCommand` and
use a systemd path unit to watch the exposure stamp. Examples are provided in
`examples/nginx-reload.path` and `examples/nginx-reload.service`.

Watch the stamp rather than an individual target. The stamp changes only after
every configured target has been replaced.

## Prometheus metrics

In continuous mode, ksg-agent serves Prometheus metrics at `/metrics` on the
configured listener.

| Metric                                                             | Meaning                                                                |
| ------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| `kube_secret_gateway_agent_exposure_healthy`                       | Whether the latest synchronization attempt succeeded.                  |
| `kube_secret_gateway_agent_sync_attempts_total`                    | Synchronization attempts.                                              |
| `kube_secret_gateway_agent_sync_errors_total`                      | Failed synchronization attempts.                                       |
| `kube_secret_gateway_agent_changes_total`                          | Successful synchronizations that installed changed targets.            |
| `kube_secret_gateway_agent_last_attempt_timestamp_seconds`         | Time of the latest attempt.                                             |
| `kube_secret_gateway_agent_last_successful_sync_timestamp_seconds` | Time of the latest successful synchronization, including `304`.         |
| `kube_secret_gateway_agent_last_change_timestamp_seconds`          | Time targets were last installed successfully.                          |
| `kube_secret_gateway_agent_sync_duration_seconds`                  | Histogram of synchronization duration.                                 |
| `kube_secret_gateway_agent_build_info`                             | Running ksg-agent version.                                             |

Every synchronization metric uses the configured `exposure` name as its only
identity label. Secret values, credentials, destination paths, and command
output are never exposed.

## Update and failure behavior

ksg-agent validates the complete response and renders every target before
touching any of them. It writes each file to a temporary file beside its
destination, flushes it, sets its owner, group and mode, and renames it over
the destination. Each replacement is atomic, but the targets
as a group are not a filesystem transaction.

If a crash occurs between renames, the ETag has not yet been committed. The
next run fetches the complete exposure and repairs every target. Reload
commands and stamp watchers run only after all replacements finish.

Fetch, validation and rendering errors leave installed files untouched. A
failure to set a file's owner happens before any rename, so it also changes
nothing. A reload failure leaves new files installed but does not commit the
ETag, so the next interval reinstalls the targets and retries the reload. A missing upstream Secret does
not delete files already installed on the host.

## Troubleshooting

ksg-agent logs to standard error, which the provided service sends to the
systemd journal:

```sh
journalctl -u kube-secret-gateway-agent
```

| Status | What to check                                                                                                  |
| ------ | -------------------------------------------------------------------------------------------------------------- |
| `3xx`  | `gateway.url` has the wrong scheme, host or path; ksg never redirects, and ksg-agent does not follow redirects. |
| `401`  | The exposure username or password is incorrect, or the password file ends with a line break.                   |
| `404`  | The exposure name is wrong or the host is outside its `allowedCidrs`.                                         |
| `503`  | A source or authentication Secret is missing or incomplete; check ksg logs and metrics.                       |

`-check` confirms that password files can be read locally; it cannot confirm
that ksg accepts the credentials.

## Command reference

| Flag               | Default                                      | Meaning                                                                |
| ------------------ | -------------------------------------------- | ---------------------------------------------------------------------- |
| `-config`          | `/etc/kube-secret-gateway-agent/config.yaml` | Configuration file.                                                    |
| `-state-dir`       | `/var/lib/kube-secret-gateway-agent`         | Per-exposure ETag and stamp files.                                     |
| `-once`            | off                                          | Synchronize selected exposures once and exit.                          |
| `-exposure`        | all                                          | Comma-separated exposure names to synchronize.                         |
| `-command-timeout` | `2m`                                         | Maximum runtime for `onChangeCommand`.                                 |
| `-check`           | off                                          | Validate configuration and credentials without contacting ksg.        |
| `-log-level`       | `info`                                       | `debug`, `info`, `warn`, or `error`.                                 |
| `-log-format`      | `text`                                       | `text` or `json`.                                                       |
| `-version`         |                                              | Print the version.                                                     |

Exit status is `0` for success, `1` when a one-shot synchronization fails,
and `2` for invalid arguments, configuration, or credentials.

## Limitations

- One exposure comes from one Kubernetes Secret.
- Setting another owner or group needs root or `CAP_CHOWN`.
- Configuration changes require a restart. So does replacing `caFile`.
- Metrics are available only in continuous mode. Monitor one-shot services
  through their exit status and systemd timer state.
- ksg distributes values; it cannot revoke copies already delivered.

## Development

From the `agent/` directory:

```sh
go test ./...
go test -race ./...
go vet ./...
go build -o kube-secret-gateway-agent ./cmd/kube-secret-gateway-agent
```

Tests use an in-memory ksg and require no Kubernetes or external network
access. Maintainers can use `scripts/build-release.sh` to create
cross-platform binaries and a `SHA256SUMS` file.
