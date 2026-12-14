# Getting started

This page installs the webhook into a cluster that already runs cert-manager, and configures one
Issuer that uses it. For every field, see [Configuration](configuration.md).

## Prerequisites

- A Kubernetes cluster with [cert-manager](https://cert-manager.io/docs/installation/) installed.
- Helm 3.
- A netcup account with an API key for the domain. Create the key in the netcup customer control
  panel.
- For domains on the legacy CCP backend, the customer number and API password as well.

## 1. Create the secret

The webhook reads the credentials from a Kubernetes secret in the cert-manager namespace. The secret
is read on every challenge, so you do not need to restart anything after you change it.

REST API (domains on netcup's current DNS backend), which needs only an API key:

```sh
kubectl create secret generic netcup-secret -n cert-manager \
  --from-literal=api-key=<api-key>
```

Legacy CCP API, which needs all three values:

```sh
kubectl create secret generic netcup-secret -n cert-manager \
  --from-literal=customer-number=<customer-number> \
  --from-literal=api-key=<api-key> \
  --from-literal=api-password=<api-password>
```

Set `customer-number` and `api-password` together or not at all. The webhook rejects a secret that
has only one of them. See [Configuration](configuration.md#secret-keys) for how the API is selected.

## 2. Install the webhook

```sh
helm install webhook-netcup oci://ghcr.io/aellwein/cert-manager-webhook-netcup/cert-manager-webhook-netcup \
  --namespace cert-manager
```

The chart installs into the `cert-manager` namespace and uses the group name `com.netcup.webhook` by
default. Check the rollout:

```sh
kubectl get pods -n cert-manager
```

## 3. Configure an Issuer

Create an `Issuer` or `ClusterIssuer` that uses the webhook solver. This example assumes the secret
is called `netcup-secret` and lives in the `cert-manager` namespace:

```yaml
apiVersion: cert-manager.io/v1
kind: Issuer   # or ClusterIssuer
metadata:
  name: netcup-issuer
  namespace: cert-manager
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    email: you@example.com
    privateKeySecretRef:
      name: netcup-issuer-account-key
    solvers:
      - dns01:
          webhook:
            groupName: com.netcup.webhook
            solverName: netcup
            config:
              secretRef: netcup-secret
              secretNamespace: cert-manager
```

For the full DNS-01 setup, see the
[cert-manager DNS-01 documentation](https://cert-manager.io/docs/configuration/acme/dns01/).

## 4. Request a certificate

Request a certificate that uses the Issuer. Its challenge is answered by the webhook. The DNS records
are created under `_acme-challenge.<domain>` and removed after the check. If the certificate stays in
`Pending`, see the cert-manager `Challenge` resource and the webhook logs:

```sh
kubectl describe challenges -A
kubectl get deploy -n cert-manager
kubectl logs -n cert-manager deploy/<webhook-deployment-name>
```

Use the deployment name from the `kubectl get deploy` output.


