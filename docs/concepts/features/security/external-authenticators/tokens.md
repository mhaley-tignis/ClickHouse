---
description: 'Guide to configuring self-hosted, server-side JWT (bearer token) authentication for ClickHouse'
sidebar_label: 'Token processors'
sidebar_position: 56
slug: /operations/external-authenticators/tokens
title: 'Token processors and the token user directory'
doc_type: 'reference'
---

import SelfManaged from '@site/docs/_snippets/_self_managed_only_no_roadmap.md';

<SelfManaged />

Self-managed ClickHouse can authenticate clients that present a signed JSON Web Token
(JWT) as a bearer token. The server verifies the token against an identity provider's
published keys (a [JSON Web Key Set](https://datatracker.ietf.org/doc/html/rfc7517),
"JWKS") and authenticates the request as an **ephemerally-provisioned user** derived
from the token's claims.

This differs from [Cloud JWT authentication](/operations/external-authenticators/jwt):
it is configured entirely from the server config, uses JWKS-only validation, and maps
the token to ClickHouse roles through a user directory that you control.

Like Cloud JWT users, these users are provisioned, not declared: there is no
`CREATE USER ... IDENTIFIED WITH jwt` statement — attempting it raises an exception. The
token lifecycle *is* the user lifecycle.

## Overview {#overview}

Configuration has two parts:

1. One or more **token processors** under `<token_processors>` that each describe how to
   fetch keys and what to verify on a token.
2. One or more **token user directories** (`<token>` under `<user_directories>`) that each
   accept tokens validated by a named processor and map them to provisioned users.

The authentication flow is:

1. A client presents a signed JWT (HTTP `Authorization: Bearer <token>` header, or the
   native protocol's bearer field).
2. The server tries the configured token processors **in config-declaration order**; the
   first to validate the token wins. Validation verifies the signature against the JWKS
   and enforces `iss` / `aud` / `typ` / `exp` and any extra required claims.
3. The validated identity (username, role names, expiry) is cached, then handed to the
   token user directory pinned to the validating processor, which provisions the user.

## Token processor definition {#token-processor-definition}

Each child of `<token_processors>` defines one named processor. The name is operator-chosen
and is referenced by a token user directory's `<processor>`.

```xml
<clickhouse>
    <token_processors>
        <my_idp>
            <type>jwt_dynamic_jwks</type>

            <!-- JWKS source (dynamic): fetched and cached from this URL -->
            <jwks_uri>https://idp.example.com/.well-known/jwks.json</jwks_uri>
            <jwks_cache_lifetime>3600</jwks_cache_lifetime>
            <connection_timeout_ms>1000</connection_timeout_ms>
            <receive_timeout_ms>30000</receive_timeout_ms>
            <send_timeout_ms>30000</send_timeout_ms>

            <!-- what to verify on the token -->
            <expected_issuer>https://idp.example.com/</expected_issuer>
            <expected_audience>clickhouse</expected_audience>
            <expected_typ>at+jwt</expected_typ>
            <allow_no_expiration>false</allow_no_expiration>
            <verifier_leeway>60</verifier_leeway>

            <!-- identity extraction -->
            <username_claim>sub</username_claim>
            <roles_claim>clickhouse:roles</roles_claim>

            <!-- extra required claims: each value is a JSON literal, matched by type and
                 value against the token payload. Quote string values. -->
            <claims>
                <email_verified>true</email_verified>        <!-- boolean -->
                <department>"engineering"</department>       <!-- string (quoted) -->
            </claims>

            <token_cache_lifetime>3600</token_cache_lifetime>
        </my_idp>
    </token_processors>
</clickhouse>
```

### JWKS source {#jwks-source}

The processor `type` selects how signing keys are obtained:

- `jwt_dynamic_jwks` — fetch and cache the key set from `jwks_uri`. The URL is checked at
  startup against [`<remote_url_allow_hosts>`](/operations/server-configuration-parameters/settings#remote_url_allow_hosts).
- `jwt_static_jwks` — supply the key set directly, with exactly one of `static_jwks`
  (inline JSON) or `static_jwks_file` (a path). A file is re-read when its modification time
  changes, so rotating keys does not require a config reload.

```xml
<!-- static JWKS variant -->
<type>jwt_static_jwks</type>
<static_jwks>{"keys":[ ... ]}</static_jwks>              <!-- OR -->
<static_jwks_file>/etc/clickhouse-server/jwks.json</static_jwks_file>
```

### Processor settings {#processor-settings}

| Key | Default | Applies to | Meaning |
|---|---|---|---|
| `type` | required | all | `jwt_dynamic_jwks` or `jwt_static_jwks` |
| `jwks_uri` | — | dynamic | URL to fetch the JWKS from (allowlist-checked) |
| `jwks_cache_lifetime` | `3600` | dynamic | seconds a fetched JWKS is cached |
| `connection_timeout_ms` / `receive_timeout_ms` / `send_timeout_ms` | `1000` / `30000` / `30000` | dynamic | JWKS fetch timeouts |
| `static_jwks` / `static_jwks_file` | — | static | JWKS inline / from file (set exactly one) |
| `expected_issuer` | `""` | all | required `iss`; empty disables the check |
| `expected_audience` | `""` | all | required `aud`; set to enforce it |
| `expected_typ` | `""` | all | required JOSE `typ` header |
| `allow_no_expiration` | `false` | all | accept tokens that omit `exp` |
| `verifier_leeway` | `60` | all | allowed clock skew, seconds |
| `username_claim` | `sub` | all | claim used as the ClickHouse username |
| `roles_claim` | `clickhouse:roles` | all | claim holding a JSON array of ClickHouse role names |
| `claims` | none | all | extra required claims; each value is a JSON literal (see below) |
| `token_cache_lifetime` | `3600` | all | caps the validated-token cache entry TTL |

:::note `<claims>` values are JSON literals
Each `<claims>` child's value is parsed as a JSON literal and matched against the token's
payload by **both type and value**: `<x>true</x>` matches the boolean `true`, `<x>42</x>` the
number `42`, and `<x>"true"</x>` the string `"true"`. **String values must be quoted** —
`<department>"engineering"</department>`, not `<department>engineering</department>`. A value
that is not valid JSON is a configuration error: the processor is rejected (and logs why) at
startup, so it authenticates no tokens until fixed.
:::

:::note Pin `expected_audience` and `expected_issuer`
Leaving `expected_audience` empty makes a token minted by the same IdP for any relying
party — including a different ClickHouse deployment — acceptable here. The server logs a
startup warning when `expected_audience`, `expected_issuer`, or `expected_typ` is not set.
:::

## Token user directory {#token-user-directory}

A `<token>` entry under `<user_directories>` maps validated tokens to provisioned users. It
accepts only tokens validated by the processor named in `<processor>`.

```xml
<clickhouse>
    <user_directories>
        <token>
            <processor>my_idp</processor>

            <common_roles>
                <reader/>
            </common_roles>

            <roles_mapping>
                <map><from>idp-admins</from><to>ch_admin</to></map>
                <map><from>idp-analysts</from><to>ch_analyst</to></map>
            </roles_mapping>

            <default_profile>readonly</default_profile>

            <networks>
                <ip>10.0.0.0/8</ip>
                <host>app.internal</host>
                <host_regexp>.*\.internal$</host_regexp>
            </networks>
        </token>
    </user_directories>
</clickhouse>
```

### Directory settings {#directory-settings}

| Key | Default | Meaning |
|---|---|---|
| `processor` | **required** | accept only tokens validated by this `token_processors` entry |
| `common_roles` | none | roles granted to every provisioned user |
| `roles_mapping` | none | optional `<map><from>`/`<to>` list; renames names from the roles claim |
| `default_profile` | none | settings profile for provisioned users |
| `networks` | any host | IP allowlist (`ip` / `host` / `host_regexp` children) |

### Role handling {#role-handling}

Role handling is intentionally simple. For each login, the server:

1. reads the role names from the token's `roles_claim`;
2. renames them via `roles_mapping` (unmapped names pass through unchanged);
3. adds the `common_roles`;
4. grants the resulting names that already exist as ClickHouse roles.

A name that does not resolve to an existing role is skipped with a warning. Grants are
rebuilt on every login, so a role removed from the token (or dropped in ClickHouse) does
not linger.

## Session expiry {#session-expiry}

The token's `exp` becomes the provisioned user's `valid_until`. ClickHouse re-checks this on
every query, so a native-protocol session cannot outlive the token. HTTP requests are
re-validated per request.

## See also {#see-also}

- [Cloud JWT authentication](/operations/external-authenticators/jwt)
- [LDAP external user directory](/operations/external-authenticators/ldap#ldap-external-user-directory)
