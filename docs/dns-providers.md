# DNS providers

For [step 3 of the Tutorial](tutorial.md#3-access-to-your-dns-providers-api): how to get a key for the API of your DNS provider, and what to
write into TinyPKI's configuration. You only need the section of your own provider. Each one ends with two things for step 4 of the
Tutorial: the lines for `dns-credentials.env`, and the value of `TINYPKI_DNS_PROVIDER`.

| Provider | |
|---|---|
| Amazon Route 53 | [go to the section](#amazon-route-53) |
| Cloudflare | [go to the section](#cloudflare) |
| DigitalOcean | [go to the section](#digitalocean) |
| Gandi | [go to the section](#gandi) |
| Hetzner | [go to the section](#hetzner) |
| OVH | [go to the section](#ovh) |
| any other one | [go to the section](#another-provider) |
| one without an API, or whose keys allow too much | [a zone only for the challenge](#a-zone-only-for-the-challenge) |

The examples are for the zone `example.com`. The key must not expire, or you have to replace it in time: the certificates are renewed about
every two months. After changing `dns-credentials.env` later, run `docker compose up -d --force-recreate wildcard`.

TinyPKI uses [lego](https://go-acme.github.io/lego/dns/) for this. Its page for each provider has all variables.

## Amazon Route 53

1. Create an IAM user with the policy from [lego's page](https://go-acme.github.io/lego/dns/route53/), limited to the hosted zone of
   `example.com`, and an access key for this user.
2. For `dns-credentials.env`:
   ```
   AWS_ACCESS_KEY_ID=...
   AWS_SECRET_ACCESS_KEY=...
   AWS_REGION=us-east-1
   AWS_HOSTED_ZONE_ID=...
   ```
3. `TINYPKI_DNS_PROVIDER=route53`

[Continue with the Tutorial](tutorial.md#4-configuration)

## Cloudflare

1. Create an API token with the permissions Zone / DNS / Edit and Zone / Zone / Read, only for the zone `example.com`.
2. For `dns-credentials.env`:
   ```
   CF_DNS_API_TOKEN=...
   ```
3. `TINYPKI_DNS_PROVIDER=cloudflare`

> [!IMPORTANT]
> Leave the record `*.gw` at "DNS only". Cloudflare's proxy would break mTLS.

[Continue with the Tutorial](tutorial.md#4-configuration)

## DigitalOcean

1. Create a personal access token that may manage domains.
2. For `dns-credentials.env`:
   ```
   DO_AUTH_TOKEN=...
   ```
3. `TINYPKI_DNS_PROVIDER=digitalocean`

[Continue with the Tutorial](tutorial.md#4-configuration)

## Gandi

1. Create a personal access token that may manage the domain's records.
2. For `dns-credentials.env`:
   ```
   GANDIV5_PERSONAL_ACCESS_TOKEN=...
   ```
3. `TINYPKI_DNS_PROVIDER=gandiv5`

[Continue with the Tutorial](tutorial.md#4-configuration)

## Hetzner

1. In the Hetzner Console, open the project that has the zone, and create an API token with read and write access.
2. For `dns-credentials.env`:
   ```
   HETZNER_API_TOKEN=...
   ```
3. `TINYPKI_DNS_PROVIDER=hetzner`

[Continue with the Tutorial](tutorial.md#4-configuration)

## OVH

1. Open this address, with your domain instead of `example.com` in all three places, and sign in. For an account at OVH Canada, the
   host is `ca.api.ovh.com` and the path `/createToken/`.
   ```
   https://auth.eu.ovhcloud.com/api/createToken?POST=/domain/zone/example.com/record&POST=/domain/zone/example.com/refresh&DELETE=/domain/zone/example.com/record/*
   ```
2. The form should list exactly these rights; add them if it doesn't:

   | Method | Path |
   |---|---|
   | `POST` | `/domain/zone/example.com/record` |
   | `POST` | `/domain/zone/example.com/refresh` |
   | `DELETE` | `/domain/zone/example.com/record/*` |
3. Choose **unlimited** validity: otherwise the renewal fails once the key has expired. If your server has a fixed address, allow only
   that one.
4. For `dns-credentials.env`, with the three values that it shows (`ovh-ca` for OVH Canada):
   ```
   OVH_ENDPOINT=ovh-eu
   OVH_APPLICATION_KEY=...
   OVH_APPLICATION_SECRET=...
   OVH_CONSUMER_KEY=...
   ```
5. `TINYPKI_DNS_PROVIDER=ovh`

If the log of `wildcard` later says `This call has not been granted` or `This application key is invalid`, the key is mistyped or lacks
one of these rights.

> [!NOTE]
> OVH can't limit a key to one name in a zone, so whoever has it can change all records of `example.com`. If that's too much, see
> [A zone only for the challenge](#a-zone-only-for-the-challenge).

[Continue with the Tutorial](tutorial.md#4-configuration)

## Another provider

[lego's list](https://go-acme.github.io/lego/dns/) has more than a hundred providers. The page of yours has:

1. the permissions that the key needs. Give it no others, and limit it to the zone if that's possible;
2. the variables for `dns-credentials.env`, one `NAME=value` in each line;
3. the provider's code, for `TINYPKI_DNS_PROVIDER`.

[Continue with the Tutorial](tutorial.md#4-configuration)

## A zone only for the challenge

If your provider has no API, or its keys allow too much, let another zone answer for the challenge. Take a domain that is used for nothing
else, for example `example-acme.net`, at any provider from lego's list, and add one record to `example.com` by hand:

| Name | Type | Value |
|---|---|---|
| `_acme-challenge.gw` | `CNAME` | `gw.example-acme.net.` |

Then follow the section of the provider of `example-acme.net`, with a key for that zone. lego follows the record, and nobody with this key can
change `example.com`.
