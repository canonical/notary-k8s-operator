# Production blueprint (k8s)

This document outlines recommendations for operating Notary in a production
environment with the [`notary-k8s`](https://charmhub.io/notary-k8s) charm.

```mermaid
flowchart LR
    subgraph Workloads["Workload model"]
        W1["Workload charm 1"]
        W2["Workload charm 2"]
        W3["Workload charm 3"]
    end

    subgraph Control["Control model"]
        N["notary-k8s · 3 units"]
        CA["LEGO or Self-Signed Certificates"]
        Ingress["Ingress integrator"]
        S3["S3 integrator"]
        subgraph COS["COS bundle"]
            Grafana["Grafana"]
            Prometheus["Prometheus"]
            Loki["Loki"]
            Tempo["Tempo"]
        end
    end

    W1 ---|"managed-certificates"| N
    W2 ---|"self-signed-certificates"| N
    W3 ---|"acme-certificates"| N
    W1 -.-|"send-access-ca-certificate"| N
    W2 -.-|"send-access-ca-certificate"| N
    W3 -.-|"send-access-ca-certificate"| N

    N ---|"access-certificates"| CA
    N ---|"ingress"| Ingress
    N -.-|"s3-parameters (backup actions: single unit only)"| S3
    N ---|"grafana-dashboard"| Grafana
    N ---|"metrics"| Prometheus
    N ---|"logging"| Loki
    N -.-|"tracing"| Tempo
```

[Original Kubernetes diagram (PNG)](../images/production-blueprint-k8s.png)

The diagram separates the **workload model**, where charms request certificates,
from the **control model**, where `notary-k8s` runs. The control model shows Notary
with an API certificate provider and integrations for ingress, observability,
and S3. Each workload charm illustrates a different certificate signing mode;
the three modes are not tied to individual Notary units.

## Infrastructure

Notary units form a [dqlite](https://dqlite.io/) cluster that replicates the
Notary database between units. Run the Kubernetes cluster on at least three
worker nodes, spread across failure domains (for example, availability zones),
and make sure each Notary unit is scheduled on a different node. If one node
hosts two of the three voting units, losing that node loses quorum.

Units reach each other directly, pod to pod, on the dqlite port (`9000/TCP`)
and the Notary API port (`2111/TCP`). Peers authenticate on the dqlite port only
through cluster TLS; if you use Kubernetes network policies, allow traffic on
port `9000` between Notary units only.

## High Availability

Notary should be deployed with a total of **3 units**.

```shell
juju deploy notary-k8s --channel=1/stable --trust -n 3
```

dqlite keeps three voting members. A three-unit deployment keeps serving
requests when one unit is lost. A two-unit deployment provides no additional
fault tolerance: the second unit joins as a spare, not as a voter. Units beyond
three also join as non-voting members and do not increase the number of failures
the cluster can tolerate. See
[Run a Notary cluster](https://canonical-notary.readthedocs-hosted.com/en/latest/how-to/cluster/)
for how clustering works.

When scaling down, remove one unit at a time and wait for the application to
become `active` before removing the next. Removing two voting units at once
loses quorum.

## TLS and Access

Set `external-hostname` to the stable name clients use for Notary's API and web
UI before issuing certificates that include a CRL distribution point.

The `LEGO/SSC` box shows two alternatives for providing Notary's own API
certificate. Integrate `notary-k8s:access-certificates` with either
`lego:certificates` for ACME-issued certificates or
`self-signed-certificates:certificates` for a private CA whose root you distribute
to clients. This is separate from the certificates Notary issues to workloads.

The **Ingress-Integrator** box represents a provider for `notary-k8s:ingress`,
for example `traefik:ingress` on `traefik-k8s`. Configure the public endpoint's
certificate and ensure the proxy trusts Notary's HTTPS certificate.

## Certificates for workloads

The three workload charms in the diagram are examples. Offer the corresponding
Notary endpoints from the control model and integrate each workload charm's
`tls-certificates` requirer endpoint (often named `certificates`) with the offer.

| Workload in the diagram | Notary endpoint | How the certificate is signed |
| --- | --- | --- |
| Workload Charm 1 | `managed-certificates` | Requests wait for an operator to sign them in Notary or upload an externally signed chain. Use this path if your CA sets a custom lifetime. |
| Workload Charm 2 | `self-signed-certificates` | Notary automatically signs requests using the Notary Charm CA. |
| Workload Charm 3 | `acme-certificates` | Notary signs through the configured ACME provider. Configure `email`, `server`, `plugin`, and `plugin-config-secret-id` first. |

For example, offer the managed signing endpoint from a model named `control`:

```shell
juju offer -m control notary-k8s:managed-certificates managed-certificates
juju integrate -m workloads workload-1:certificates admin/control.managed-certificates
```

Use your model owner, application name, and endpoint in place of those in the
example. See [Manage certificates](../how-to/manage-certificates.md) for the
signing modes and certificate delivery timing.

The diagram shows `send-access-ca-certificate` alongside each signing relation.
It is a **separate, optional** integration with a `certificate_transfer` requirer
endpoint. It sends the CA for **Notary's API certificate** when a workload needs
to trust that API. The workload's own leaf and issuer chain are returned on its
signing relation, not on this CA transfer relation.

## Observability

The diagram places the COS bundle in the same Kubernetes control model as
Notary. With the example application names below, integrate the following endpoints:

| Notary endpoint | COS charm | Example COS endpoint | Purpose |
| --- | --- | --- | --- |
| `grafana-dashboard` | `grafana-k8s` | `grafana:grafana-dashboard` | Notary dashboards |
| `metrics` | `prometheus-k8s` | `prometheus:metrics-endpoint` | Metrics and certificate-expiry alerts |
| `logging` | `loki-k8s` | `loki:logging` | Workload logs |
| `tracing` (optional) | `tempo-coordinator-k8s` | `tempo:tracing` | Charm traces |

See [Certificate-expiry alerts](certificate-expiry-alerts.md) for the thresholds.
Certificate metrics come from the replicated database: do not sum copies of the
same certificate metric across units.

## Storage

The Notary charm declares minimum storage sizes for its volumes. Juju will provision
at least these amounts when deploying.

> **Important:** Storage declarations cannot be changed after deployment on
> Kubernetes.

The charm defines the following storage volumes:

| Storage name | Purpose                                            | Minimum size |
| ------------ | -------------------------------------------------- | ------------ |
| `database`   | Notary database (dqlite data directory)            | 1G           |
| `config`     | Notary configuration file and API TLS certificate  | 5M           |

The `database` volume holds every certificate request, certificate, and
certificate authority that Notary manages. Size it for the number of
certificates you expect to manage over the lifetime of the deployment.

You can provision **larger** volumes at deploy time using the `--storage` flag:

```shell
juju deploy notary-k8s --channel=1/stable --trust -n 3 \
  --storage database=10G
```

Note that some filesystems (e.g. XFS) enforce a minimum allocation unit larger than
the declared minimums. In such cases, use the `--storage` flag to specify sizes
compatible with your filesystem.

## Backup and Restore

The diagram shows `s3-integrator` connected to Notary for S3 configuration.
Use this integration for backups on a **single-unit** deployment, and configure
the integrator with your S3-compatible bucket and credentials:

```shell
juju integrate notary-k8s:s3-parameters s3-integrator:s3-credentials
```

See [Back up and restore](../how-to/backup-restore.md) for the configuration
and actions. The charm's `create-backup` and `restore-backup` actions do not
support the three-unit deployment shown above. Replication tolerates the loss
of one unit, but cannot recover from the loss of the whole cluster.

Backups do not include Juju secrets. Keep a copy of the admin credentials from
the charm's Juju secret with your disaster recovery records.
