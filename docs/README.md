# cert-manager-webhook-netcup documentation

cert-manager-webhook-netcup is a [cert-manager](https://cert-manager.io) webhook that solves ACME
DNS-01 challenges for domains hosted at [netcup](https://www.netcup.eu).

Start with the page that matches your situation:

| Page                                  | Read it when                                                   |
| ------------------------------------- | -------------------------------------------------------------- |
| [Getting started](getting-started.md) | You want to install the webhook and solve a first challenge.   |
| [Configuration](configuration.md)     | You need the secret keys, Issuer fields, or Helm chart values. |
| [Development](development.md)         | You want to build, test, or release the webhook.               |

For the netcup APIs themselves, see the official documentation at
[netcup.com/en/helpcenter/documentation/netcup-api](https://www.netcup.com/en/helpcenter/documentation/netcup-api).

Not sure which API your domain uses? Check in the netcup customer control panel which DNS backend the
domain is on. The REST API needs an API key. The legacy CCP API needs a customer number, an API key,
and an API password.

For contributing, see [CONTRIBUTING.md](../CONTRIBUTING.md). To report a vulnerability, see
[SECURITY.md](../SECURITY.md).


