# Configuration

This page lists everything you can configure: the secret keys, the Issuer fields, and the Helm chart
values. For a first install, follow [Getting started](getting-started.md).

## Secret keys

The webhook reads the credentials from a Kubernetes secret. The secret is read on every challenge, so
changes take effect without a restart.

| Key               | Required        | Meaning                                |
| ----------------- | --------------- | -------------------------------------- |
| `api-key`         | Always          | netcup API key, used by both APIs.     |
| `customer-number` | Legacy API only | netcup customer number.                |
| `api-password`    | Legacy API only | netcup API password for the CCP login. |

The webhook selects the API from the keys present:

- If `customer-number` and `api-password` are both present, the **legacy CCP API** is used.
- If neither is present, the **REST API** is used. It needs only `api-key`.
- If only one of `customer-number` and `api-password` is present, the webhook returns an error that
  names the missing key. It does not fall back to the REST API.

Each challenge has a record of its own, so challenges for one name do not disturb each other. The legacy CCP
API takes the last two labels of a name for the domain, so it does not work for domains such as
`example.co.uk`.

A domain is managed through one API only. To move a domain from the legacy API to the REST API, replace
`api-key` with the REST API key and remove `customer-number` and `api-password`.

## Issuer solver fields

The solver is set in the `dns01.webhook` stanza of an `Issuer` or `ClusterIssuer`:

| Field                    | Required | Meaning                                                                |
| ------------------------ | -------- | ---------------------------------------------------------------------- |
| `groupName`              | Yes      | Must match the chart value `groupName` (default `com.netcup.webhook`). |
| `solverName`             | Yes      | Must be `netcup`.                                                      |
| `config.secretRef`       | Yes      | Name of the secret that holds the keys above.                          |
| `config.secretNamespace` | No       | Secret namespace; defaults to the Certificate's namespace.             |

Use `secretNamespace` when the Certificate and the secret are in different namespaces, for example when
one `ClusterIssuer` serves certificates in many namespaces.

## Helm chart values

Set values with `--set key=value` or a values file. The chart lives in
`charts/cert-manager-webhook-netcup`. The most common values:

| Value                            | Meaning (default)                                                |
| -------------------------------- | ---------------------------------------------------------------- |
| `groupName`                      | API group name, must match solvers (`com.netcup.webhook`)        |
| `certManager.namespace`          | Namespace of cert-manager (`cert-manager`)                       |
| `certManager.serviceAccountName` | Service account of cert-manager (`cert-manager`)                 |
| `image.repository`               | Container image (`ghcr.io/aellwein/cert-manager-webhook-netcup`) |
| `image.tag`                      | Image tag, used while `image.hash` is empty (`0.0.0`)            |
| `image.hash`                     | Image digest, set at release; overrides `tag` (empty)            |
| `image.pullPolicy`               | Image pull policy (`IfNotPresent`)                               |
| `service.port`                   | Port of the webhook service (`443`, type `ClusterIP`)            |
| `resources`                      | CPU and memory requests and limits (not set)                     |
| `nodeSelector`                   | Node selector for the pod (empty)                                |
| `deploymentAnnotations`          | Annotations on the Deployment, not its pods (empty)              |

The chart sets a hardened pod and container security context: non-root user `10001`, a read-only root
file system, all capabilities dropped, and privilegeEscalation disabled. Change these only if you know
why.

Example, with a memory limit:

```sh
helm upgrade webhook-netcup oci://ghcr.io/aellwein/cert-manager-webhook-netcup/cert-manager-webhook-netcup \
  --namespace cert-manager \
  --set resources.limits.memory=128Mi
```

## Environment variables

The webhook reads one environment variable, `GROUP_NAME`. The chart sets it from `groupName`. You do not
need to set it yourself when you install with the chart.

## Domains on different netcup backends

A domain is managed either through the REST API or through the legacy CCP API, never both. An account can
hold some of each while netcup migrates. The secret selects one API, so such an account needs a separate
solver or `Issuer` per API. Each one names its own secret and is selected by `dnsZones`.

## CNAME delegation

With `cnameStrategy: Follow`, cert-manager resolves the CNAME chain itself and asks the webhook to write the
record at the target name. The ACME endpoints of the REST API can only manage `_acme-challenge` records, so
the target has to be one:

```
# works
_acme-challenge.example.com.  CNAME  _acme-challenge.example-com.delegated.de.

# rejected: the target carries no _acme-challenge prefix
_acme-challenge.example.com.  CNAME  validation.delegated.de.
```

The legacy CCP API has no such restriction. A delegation to a prefix-less target therefore needs legacy
credentials for that domain. Switching such a setup from legacy credentials to a REST key will stop it
working.





