# Production blueprint (machine)

This document outlines recommendations for operating Notary in a production
environment with the [`notary`](https://charmhub.io/notary) charm.

```mermaid
flowchart LR
    subgraph Workloads["Workload model"]
        W1["Workload charm 1"]
        W2["Workload charm 2"]
        W3["Workload charm 3"]
    end

    subgraph Control["Control model"]
        N["notary · 3 units"]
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

    N ---|"ingress"| Ingress
    N -.-|"s3-parameters (backup actions: single unit only)"| S3
    N ---|"grafana-dashboard"| Grafana
    N ---|"metrics"| Prometheus
    N -.-|"Snap logs via host collector (not a Juju relation)"| Loki
    N -.-|"tracing"| Tempo
```

[Original machine diagram (PNG)](../images/production-blueprint-machine.png)

The diagram separates the **workload model**, where charms request certificates,
from the **control model**, where `notary` runs. The control model shows Notary
with ingress, observability, and S3 integrations. Each workload charm
illustrates a different certificate signing mode; the three modes are not tied to
individual Notary units.

## Infrastructure

Notary units form a [dqlite](https://dqlite.io/) cluster that replicates the
Notary database between units. Deploy each Notary unit on its own machine, and
spread the machines across failure domains (for example, availability zones).
On clouds that expose availability zones, Juju distributes the units of an
application across zones automatically. Do not place several Notary units in
containers on the same host: losing that host loses quorum.

Units must reach each other on the dqlite port (`9000/TCP`) and the Notary API
port (`2111/TCP`). Peers authenticate on the dqlite port only through cluster
TLS, so restrict access to port `9000` to Notary units in your firewall or
security groups.

## High Availability

Notary should be deployed with a total of **3 units**.

```shell
juju deploy notary --channel=1/stable --base ubuntu@24.04 --trust -n 3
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

### Snap refreshes

The charm runs Notary from the `notary` snap. By default, snapd refreshes snaps
automatically, which can restart several units at the same time and lose quorum.
Hold automatic refreshes on every unit:

```shell
juju exec --application notary -- snap refresh --hold=forever notary
```

Then refresh one unit at a time during a maintenance window, waiting for it to
rejoin the cluster and for the application to become `active` before refreshing
the next:

```shell
juju exec --unit notary/0 -- snap refresh notary
```

A hold also blocks security updates until you apply them; schedule refreshes
regularly.

## TLS and Access

Set `external-hostname` to the stable name clients use for Notary's API and web
UI before issuing certificates that include a CRL distribution point.

The machine diagram does not show an external API certificate provider. The
charm can use its generated TLS certificate or obtain one through
`notary:access-certificates` from a provider trusted by clients.

The **Ingress-Integrator** box represents a provider for `notary:ingress`. If
you use a Kubernetes ingress charm such as `traefik-k8s`, deploy it in a
Kubernetes model rather than the machine model, and offer `traefik:ingress`
to the machine model. The proxy must reach the Notary units on port `2111`
and trust their HTTPS certificates. An external load balancer is also an option.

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
juju offer -m control notary:managed-certificates managed-certificates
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

The diagram groups observability with the control services. The COS bundle
runs in a Kubernetes model, not in the Notary machine model. Use cross-model
offers for the Kubernetes endpoints in the table. Prometheus must be able to
reach the Notary units on port `2111`.

| Notary endpoint | COS charm | Example COS endpoint | Purpose |
| --- | --- | --- | --- |
| `grafana-dashboard` | `grafana-k8s` | `grafana:grafana-dashboard` | Notary dashboards |
| `metrics` | `prometheus-k8s` | `prometheus:metrics-endpoint` | Metrics and certificate-expiry alerts |
| `tracing` (optional) | `tempo-coordinator-k8s` | `tempo:tracing` | Charm traces |

The diagram shows snap logs reaching Loki through a host collector. The machine
charm's Pebble-based `logging` endpoint does not forward snap logs. Use a host log
collector to ship the journal for `snap.notary.notaryd.service` to Loki instead.

See [Certificate-expiry alerts](certificate-expiry-alerts.md) for the thresholds.
Certificate metrics come from the replicated database: do not sum copies of the
same certificate metric across units.

## Storage

The Notary charm declares the following storage:

| Storage name | Purpose                                            | Minimum size |
| ------------ | -------------------------------------------------- | ------------ |
| `database`   | Notary database (dqlite data directory)            | 1G           |
| `config`     | Notary configuration file and API TLS certificate  | 5M           |

The `database` storage holds every certificate request, certificate, and
certificate authority that Notary manages. Size it for the number of
certificates you expect to manage over the lifetime of the deployment, and back
it with a storage pool on a dedicated disk at deploy time:

```shell
juju deploy notary --channel=1/stable --base ubuntu@24.04 --trust -n 3 \
  --storage database=<pool>,10G
```

## Backup and Restore

The diagram shows `s3-integrator` connected to Notary for S3 configuration.
Use this integration for backups on a **single-unit** deployment, and configure
the integrator with your S3-compatible bucket and credentials:

```shell
juju integrate notary:s3-parameters s3-integrator:s3-credentials
```

See [Back up and restore](../how-to/backup-restore.md) for the configuration
and actions. The charm's `create-backup` and `restore-backup` actions do not
support the three-unit deployment shown above. Replication tolerates the loss
of one unit, but cannot recover from the loss of the whole cluster.

Backups do not include Juju secrets. Keep a copy of the admin credentials from
the charm's Juju secret with your disaster recovery records.
