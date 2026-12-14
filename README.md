# Kube Secret Gateway

Kube Secret Gateway (ksg) delivers Kubernetes Secrets to servers outside the
cluster and keeps them up to date.

The gateway runs in Kubernetes and serves the Secret keys you choose, each to
the networks and credential you choose. ksg-agent runs on the external server.
It installs the values as local files with the owner, group and mode you
configure, and reloads the service that uses them whenever they change.

```text
operator or cert-manager -> Kubernetes Secret -> ksg -> ksg-agent -> files on the host -> reload
```

## Why ksg exists

Inside a cluster, rotated secrets take care of themselves. A database operator
rotates its credentials, cert-manager renews its certificates, and the
workloads pick up the new Secret. That automation stops at the cluster
boundary. The VM running docker compose, the bare-metal database and the load
balancer in front of the cluster need the same passwords and certificates. In
practice someone copies them across after every rotation, or rotation is
switched off for exactly the accounts that cross the boundary.

The usual ways out all cost more than the problem:

- **A secret manager such as OpenBao or Vault.** It works, but you now run a
  stateful, sealed service. You also sync your Kubernetes Secrets into it, so
  every secret has a second copy and a second pipeline.
- **A ServiceAccount token on the host and a kubectl script.** The host now
  talks to the Kubernetes API. RBAC can grant a whole Secret but not chosen
  keys from it. The script has to handle every error itself, and when it
  fails nobody is told.

ksg leaves the secrets in Kubernetes, where they are already created and
rotated, and only delivers them. Every rotation reaches the host within one
polling interval, with no one involved, and both ends report to Prometheus.

## What ksg is

- **A one-way delivery path** from named Kubernetes Secrets to files on
  external hosts. The gateway answers a single endpoint,
  `GET|HEAD /exposures/{name}`, from memory.
- **Stateless.** The gateway keeps Secret values in memory only. There is no
  database, no unsealing and nothing to back up: it is a Deployment, a
  Service and a ConfigMap.
- **Explicit.** Each *exposure* names one Secret, the exact keys that may
  leave the cluster, the networks allowed to fetch them and the credential
  required. Nothing is exposed by default, and there is no listing endpoint.
- **Careful on the host.** ksg-agent installs one consistent snapshot of an
  exposure: every file is written and given its owner, group and mode before
  any of them is renamed into place. It can write a value as-is, concatenate
  several (a certificate and key for HAProxy) or write an `.env` file. Then
  it runs your reload command. If anything fails, the files already installed
  stay in place and the next poll tries again.

## What ksg is not

- **Not a secret manager.** ksg does not store, create, rotate or revoke
  secrets. Kubernetes stores them; your operators and cert-manager rotate
  them.
- **Not a way into the Kubernetes API.** ksg never forwards a request to
  Kubernetes and never hands out its own credentials. The worst a
  configuration mistake can do is expose the wrong Secret, and Kubernetes RBAC
  limits which Secrets ksg can read at all. Revoking that RBAC stops ksg
  serving them.
- **Not an identity or policy system.** There are no tokens, roles, policies
  or per-client identities. An exposure has one credential and one network
  allow-list; give hosts that need different access different exposures.
- **Not a template engine.** Targets have three fixed formats: one value,
  several values concatenated, or `NAME='value'` lines. A value that would be
  unsafe in an `.env` file is refused, never escaped.
- **Not able to take back what it delivered.** Once a value is on a host it
  stays there. To revoke it, rotate it at the source.

These are deliberate, and ksg will not grow them. It will not gain a write
API, an exposure listing, CRDs or a controller, client identities, templates,
push connections, agent registration or persistent storage. Each would make
ksg a weaker copy of a vault.

## ksg or a vault?

For delivering secrets that already live in Kubernetes to a few hosts outside
it:

|                          | ksg                                                       | OpenBao or Vault with its agent                                                  |
| ------------------------ | --------------------------------------------------------- | -------------------------------------------------------------------------------- |
| Source of truth          | The Kubernetes Secret your operator already writes        | Vault storage; Kubernetes Secrets have to be synced in, for example with External Secrets Operator |
| Copies at rest           | One, in Kubernetes                                        | Two: Kubernetes and vault storage                                                |
| State to run             | None; a stateless Deployment                              | A storage backend (Raft or PostgreSQL) and its backups                           |
| After a restart          | Serves as soon as it has read its Secrets                 | Starts sealed until it is unsealed or auto-unseal (KMS, HSM, static key) completes |
| What you must protect    | ksg's Secret RBAC and one password per exposure           | Unseal or recovery keys, root token, policies, auth methods                      |
| Access model             | Exact-name RBAC, listed keys, allow-list and credential on every exposure | Policies, auth methods, tokens and leases                         |
| Time to reach the host   | One agent poll; polls are answered from memory            | Sync interval plus the agent's refresh interval                                  |
| Dynamic secrets, PKI, per-client identity, detailed audit | No                       | Yes                                                                              |

**Choose ksg** when your secrets are already created and rotated in
Kubernetes, a handful of hosts outside the cluster need some of them, and you
do not want another stateful service to operate.

**Choose a vault** when you need dynamic database credentials, a certificate
authority, short-lived per-client tokens, a central audit trail, secrets that
do not start out in Kubernetes, or separate policies for many teams. If you
find yourself wanting ksg to do any of these, you have outgrown it. That is
the point to move to a vault, not to extend ksg.

## Example

A database operator keeps the Secret `reporting-db` in the `databases`
namespace current. A reporting server outside the cluster runs docker compose
and reads the credentials from `/opt/reporting/.env`.

On the gateway, expose the two keys to that one server:

```yaml
exposures:
  - name: reporting-db
    secretRef:
      name: reporting-db
      namespace: databases
    keys: [username, password]
    allowedCidrs: [10.20.0.15/32]
    auth:
      secretRef:
        name: reporting-db-fetcher   # username and password for the agent
        namespace: kube-secret-gateway
```

On the reporting server, write them as an `.env` file and recreate the stack
when they change:

```yaml
gateway:
  url: https://ksg.example.com
exposures:
  - name: reporting-db
    auth:
      username: reporting
      passwordFile: /etc/kube-secret-gateway-agent/reporting-db.password
    targets:
      - env:
          POSTGRES_USER: username
          POSTGRES_PASSWORD: password
        path: /opt/reporting/.env
    onChangeCommand: [docker, compose, -f, /opt/reporting/compose.yaml, up, --detach]
```

After the next rotation, the agent installs a `.env` containing both new
values and then runs `docker compose up`. Compose recreates the containers
whose environment changed.

## Components

| Component                                        | Runs                  | Purpose                                                                          |
| ------------------------------------------------ | --------------------- | -------------------------------------------------------------------------------- |
| [**kube-secret-gateway**](gateway/README.md)     | In Kubernetes         | Serves configured exposures through the HTTP API.                                |
| [**kube-secret-gateway-agent**](agent/README.md) | On a destination host | Synchronizes exposures to files and optionally reloads the service that uses them. |

ksg can also be used directly without ksg-agent; any HTTP client that sends
Basic Auth can fetch an exposure.

## Get started

- Follow the [ksg guide](gateway/README.md) to configure and deploy the
  gateway.
- Follow the [ksg-agent guide](agent/README.md) to synchronize files on an
  external host.
- See the [ksg reference](gateway/REFERENCE.md) for the complete API,
  configuration, TLS, proxy, metrics and security details.

Releases publish the ksg container image at
`ghcr.io/kabsdk/kube-secret-gateway` and attach ksg-agent binaries, checksums
and build provenance to
[GitHub Releases](https://github.com/kabsdk/kube-secret-gateway/releases).
See [CHANGELOG.md](CHANGELOG.md) for release history and breaking changes.

## Development

ksg and ksg-agent are separate Go modules joined by the root `go.work`.

```sh
make check
make test-race
make build
```

The tests require no Kubernetes cluster. Built binaries are written to
`dist/`. See [RELEASING.md](RELEASING.md) for the release process.

Licensed under the [Apache License 2.0](LICENSE).
