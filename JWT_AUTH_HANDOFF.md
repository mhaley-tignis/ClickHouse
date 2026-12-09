# JWT Authentication — Implementation Handoff

> Status: **design in progress.** This document is built top-down, one layer at a
> time. It currently specifies the **entry points**, the **layer directly beneath
> them**, and the parts of Layer 2 settled so far. Remaining pieces are listed under
> "To implement".

## Goal

Add **self-hosted, server-side JWT authentication** to ClickHouse. A client
presents a signed JWT as a bearer token; the server verifies it against an identity
provider's published keys (**JWKS**) and authenticates the request as an
ephemerally-provisioned user.

Settled scope (treat as fixed):

- **JWKS validation.** Verify the token signature against the IdP's JSON Web Key
  Set — fetched from a URL (dynamic) or supplied locally (static).
- **Users are provisioned, not declared.** `CREATE USER ... IDENTIFIED WITH jwt`
  raises an exception (matching official ClickHouse — the token lifecycle *is* the
  user lifecycle). Provision each token user on the fly from a token user directory.
- A JWT asserts a verifiable identity; derive the ClickHouse user from it.

## Starting point — what's already in this branch

This branch (`jwt-auth-rebuild`) already contains the building blocks listed below.
To compile it, build the Layer 1/2 pieces under **To build** — the entry points and
wiring already call them.

**Already implemented — reusable substrate (build on):**
- `src/Access/Credentials.{h,cpp}` — the `TokenCredentials` type (Layer 1).
- `src/Access/Common/JWKSProvider.{h,cpp}` — JWKS fetch + cache client, on ClickHouse
  HTTP infra (feeds the Layer 2 processors).
- `src/Access/TokenAuthCache.{h,cpp}` — bounded SLRU token cache with the serve-time
  TTL check (supporting).
- `src/Common/CurrentMetrics.cpp` — the two `TokenCache*` metrics `TokenAuthCache` links.
- `contrib/jwt-cpp-cmake/CMakeLists.txt` — the `jwt-cpp` build wrapper `JWKSProvider` needs.

**Already implemented — entry points / wiring (they call the Layer 1/2 code to build):**
- `src/Server/HTTP/authenticateUserByHTTP.cpp` — HTTP bearer branch (Layer 0).
- `src/Server/TCPHandler.{h,cpp}` — native-protocol bearer branch (Layer 0).
- `src/Access/AccessControl.{h,cpp}` — config wiring + token-directory registration;
  calls `ExternalAuthenticators::checkTokenCredentials` and uses `TokenAccessStorage`.

**To build — per the layers below:**
- `ExternalAuthenticators::checkTokenCredentials` (Layer 1) — the entry points call it.
- `TokenAccessStorage` (Layer 2) — the token user directory / provisioning.
- Token processors (Layer 2) — JWKS verification + claim extraction, processor config.
- Config surface, docs, tests.

## High-level flow

The entry point does three things: build the credential, **delegate** validation to
`ExternalAuthenticators::checkTokenCredentials` (Layer 1), and hand the resulting
ready credential to `Session::authenticate`. All validation work lives inside Layer 1.

```
  Layer 0 — entry point   (authenticateUserByHTTP  |  TCPHandler::receiveHello)
     │  a. build TokenCredentials(bearer_token)          // not ready: no username
     │  b. call checkTokenCredentials(credentials)
     ▼
  Layer 1 / 2A — ExternalAuthenticators::checkTokenCredentials
     · TokenAuthCache.find (serve-time TTL); on a hit, return the cached identity
     · otherwise try the processors in config order; first to validate wins:
         JWKSProvider fetches keys + verifies the signature,
         checks iss / aud / typ / exp / claims, extracts username + roles
     · populates credentials (username, roles, expiry, validating processor),
       primes the cache
     ⇒ returns true
     ▼
  Layer 0 — entry point (continued)
     │  c. credential is now ready
     │  d. call Session::authenticate(credentials)
     ▼
  Session::authenticate                                            (existing infra)
     ▼
  AccessControl::authenticate → MultipleAccessStorage::authenticate   (existing infra)
     · tries each nested storage; the first non-null AuthResult wins
     ▼
  Layer 2B — TokenAccessStorage::authenticateImpl
     · handles the token only if its processor matches this directory's <processor>
     · trusts the validated credential; grants its roles (+ common_roles)
     · creates/refreshes the user in an internal MemoryAccessStorage
     · sets valid_until from the token's exp; returns AuthResult
```

A JWT is unusual: the username lives **inside** the token, so it becomes known once
the token is validated. The entry point delegates to `checkTokenCredentials` first —
step **b** verifies the token and fills in the identity (step **c**), which lets
`Session::authenticate` proceed. That single validation at login is authoritative;
Layer 2B **trusts** the populated credential and provisions the user from it. (Expiry
*over the life of a long session* is handled separately — see "To implement".)

---

## Layer 0 — Entry points

These are **existing** ClickHouse functions; add a bearer-token branch to each and
leave the rest as-is. Both branches have the same shape:

```
TokenCredentials credentials(bearer_token);   // not ready — username unset
if (!checkTokenCredentials(credentials))       // validates + populates identity
    throw AUTHENTICATION_FAILED;
session.authenticate(credentials, address);    // carry on — credential is ready
```

### `authenticateUserByHTTP` — HTTP protocol
- File: `src/Server/HTTP/authenticateUserByHTTP.cpp`
- Trigger: request carries `Authorization: Bearer <token>` (when the bearer scheme
  is permitted for this handler).
- New branch: extract the raw token, build `TokenCredentials`, validate via
  `checkTokenCredentials`, then `Session::authenticate`.

### `TCPHandler::receiveHello` — native protocol
- File: `src/Server/TCPHandler.cpp`
- Trigger: the native-protocol hello presents a bearer token instead of a
  user/password.
- New branch: identical shape to the HTTP branch.

> The entry point does three things: wrap the token, call `checkTokenCredentials`,
> and hand the ready credential to `Session::authenticate`. Processors, JWKS, and
> provisioning all live below it.

---

## Layer 1 — One level below the entry points

### `ExternalAuthenticators::checkTokenCredentials` — the one validation call
- File: `src/Access/ExternalAuthenticators.{h,cpp}`
- Proposed signature:
  ```cpp
  bool checkTokenCredentials(const TokenCredentials & credentials) const;
  ```
- Responsibility: the **single** function through which token validation passes.
  Given a token:
  1. Try the configured token processors **in config-declaration order**; the first
     to validate the token wins.
  2. On success, populate `credentials` with the resolved **username**, **role
     names**, **effective expiry**, and **which processor validated it**.
  3. Cache the successful result so a re-presented token skips re-validation on a
     later request.
  4. Return whether validation succeeded.

### `TokenCredentials` — the in-flight credential (already exists)
- File: `src/Access/Credentials.h`
- Role: wraps the raw token and carries the resolved identity out of
  `checkTokenCredentials`. Lifecycle: constructed **not ready** (no username);
  becomes **ready** once validation sets the username. Readiness is the universal
  "has this credential been resolved yet?" signal the auth framework already uses —
  reuse it as-is for tokens.
- Accessors the layers above/below rely on: `getToken`, `getUserName` /
  `setUserName`, `getGroups` / `setGroups` (the extracted role names), `getExpiresAt`
  / `setExpiresAt`, plus a **validating-processor** marker — set at Layer 1, read by
  the directory for routing (add it to this type).

### `Session::authenticate` — hand-off into the user-scoped path (existing infra)
- Use the existing infra as-is. It is the boundary into Layer 2: it dispatches into
  the access-storage chain where the token user directory provisions the ephemeral
  user, trusting the populated credential (Layer 2B provisions directly from it).

---

## Layer 2A — validation internals (in progress)

> Hangs off `checkTokenCredentials`. Specified so far: processor config parsing
> (2A.3) and token-cache wiring (2A.4). The validation dispatch (2A.1) and the JWKS
> processor verify (2A.2) are described under "To implement".

### 2A.3 — processor config parsing (`parseTokenProcessor` + `setConfiguration`)
- File: `src/Access/ExternalAuthenticators.{h,cpp}`
- Mirror the existing section parsers. Add a free function in the anonymous
  namespace — `parseTokenProcessor(config, prefix, name)` — that reads one
  `token_processors.<name>` entry (per "Config surface" below) and returns a
  processor object, exactly as `parseLDAPServer` / `parseKerberosParams` /
  `parseHTTPAuthParams` do for their sections.
- Wire it into `ExternalAuthenticators::setConfiguration`: loop the
  `token_processors` keys **in config-declaration order** and store each result in a
  `token_processors` member that **preserves that order** (so 2A.1 can try them in
  order), mirroring the existing
  `http_auth_servers[name] = parseHTTPAuthParams(config, prefix)` loop. Log and skip
  a malformed processor, keeping the rest (sibling idiom).
- Output: the ordered processor set that `checkTokenCredentials` (2A.1) dispatches to.

### 2A.4 — `TokenAuthCache` integration (already in this branch)
- Files: `src/Access/TokenAuthCache.{h,cpp}`, consumed by `ExternalAuthenticators`.
- `find(token)` returns a fresh-or-nothing entry (serve-time TTL check); `add(token,
  entry)` inserts a validated result (the entry carries the validating processor).
- Bound each entry's lifetime **internally** (cap at the processor's
  `token_cache_lifetime`) and leave `credentials.getExpiresAt()` carrying the token's
  real `exp`, so `valid_until` (Layer 2B) can use it.

## Layer 2B — provisioning (in progress)

> Hangs off `Session::authenticate`. Specified so far: the storage class and how it
> plugs into access control (2B.1). The `authenticateImpl` body (2B.2), the role
> mapping it runs (2B.3), and `valid_until` (2B.4) are described under "To implement".

### 2B.1 — `TokenAccessStorage : IAccessStorage` (the storage class)
- File: `src/Access/TokenAccessStorage.{h,cpp}` (to build). `STORAGE_TYPE` = `"token"`.
- **Mirror `LDAPAccessStorage`** (the sibling external-auth store): subclass
  `IAccessStorage` directly and **compose** a `mutable MemoryAccessStorage
  memory_storage;` member (`LDAPAccessStorage.h:74`) — do not subclass a concrete
  store, and do not re-implement an entity store. Reuse `MemoryAccessStorage` for the
  actual users; write only the auth/provision layer on top.
- Registration is already wired in `AccessControl` (itself a `MultipleAccessStorage`):
  a `<token>` entry under `<user_directories>` dispatches to `addTokenStorage` →
  `make_shared<TokenAccessStorage>` → `addStorage`. This class is the piece that
  wiring instantiates.
- Implement the `IAccessStorage` surface as:
  - `authenticateImpl` — route + provision the user from the validated credential
    (2B.2 / 2B.3) into the internal store and return the `AuthResult`.
  - `findImpl` / `readImpl` / `findAllImpl` — delegate to the internal store, so the
    provisioned user is visible to the rest of the system by UUID (`ContextAccess`,
    `SHOW USERS`, …).
  - `insertImpl` / `removeImpl` / `updateImpl` — provisioning is internal to auth;
    treat external DDL mutation as unsupported.
- Consumed by `MultipleAccessStorage`: `authenticate` fans out to each storage's
  `authenticateImpl` (first non-null `AuthResult` wins); entity reads fan out to
  `findImpl` / `readImpl`.

## Config surface (target)

> The shape the rebuild parses. `<claims>` is **native XML**, parsed with Poco and
> matched via `jwt-cpp` accessors (settled). Dynamic JWKS is the core; `jwt_static_jwks`
> is an optional convenience.

### Server config — `token_processors`

One child per named processor (the name is operator-chosen and referenced by a
token directory's `<processor>`):

```xml
<clickhouse>
    <token_processors>
        <my_idp>
            <type>jwt_dynamic_jwks</type>   <!-- jwt_dynamic_jwks | jwt_static_jwks -->

            <!-- JWKS source (dynamic): fetched + cached from this URL -->
            <jwks_uri>https://idp.example.com/.well-known/jwks.json</jwks_uri>
            <jwks_cache_lifetime>3600</jwks_cache_lifetime>     <!-- seconds; default 3600 -->
            <connection_timeout_ms>1000</connection_timeout_ms>
            <receive_timeout_ms>30000</receive_timeout_ms>
            <send_timeout_ms>30000</send_timeout_ms>

            <!-- what to verify on the token -->
            <expected_issuer>https://idp.example.com/</expected_issuer>
            <expected_audience>clickhouse</expected_audience>
            <expected_typ>at+jwt</expected_typ>                 <!-- optional JOSE typ -->
            <allow_no_expiration>false</allow_no_expiration>
            <verifier_leeway>60</verifier_leeway>               <!-- seconds of clock skew -->

            <!-- identity extraction -->
            <username_claim>sub</username_claim>                <!-- default: sub -->
            <roles_claim>clickhouse:roles</roles_claim>         <!-- default: clickhouse:roles; JSON array of CH role names -->

            <!-- extra required claims: native XML key=value, matched against the token
                 payload (string compare via jwt-cpp accessors). Each listed claim must
                 be present with the given value for the token to pass. -->
            <claims>
                <email_verified>true</email_verified>
                <department>engineering</department>
            </claims>

            <token_cache_lifetime>3600</token_cache_lifetime>   <!-- caps the validated-token cache TTL -->
        </my_idp>
    </token_processors>
</clickhouse>
```

Source variants (replace the `jwks_uri` block):

```xml
<!-- static JWKS: provide the key set inline or from a file instead of fetching -->
<type>jwt_static_jwks</type>
<static_jwks>{"keys":[ ... ]}</static_jwks>              <!-- OR -->
<static_jwks_file>/etc/clickhouse-server/jwks.json</static_jwks_file>
```

| key | default | applies to | meaning |
|---|---|---|---|
| `type` | required | all | `jwt_dynamic_jwks` or `jwt_static_jwks` |
| `jwks_uri` | — | dynamic | URL to fetch the JWKS from (allowlist-checked) |
| `jwks_cache_lifetime` | `3600` | dynamic | seconds a fetched JWKS is cached |
| `connection_timeout_ms` / `receive_timeout_ms` / `send_timeout_ms` | `1000` / `30000` / `30000` | dynamic | JWKS fetch timeouts |
| `static_jwks` / `static_jwks_file` | — | static | JWKS inline / from file (set exactly one) |
| `expected_issuer` | `""` | all | required `iss` |
| `expected_audience` | `""` | all | required `aud`; set to enforce it |
| `expected_typ` | `""` | all | required JOSE `typ` header |
| `allow_no_expiration` | `false` | all | accept tokens that omit `exp` |
| `verifier_leeway` | `60` | all | allowed clock skew, seconds |
| `username_claim` | `sub` | all | claim used as the ClickHouse username |
| `roles_claim` | `clickhouse:roles` | all | claim holding a JSON array of ClickHouse role names |
| `claims` | none | all | extra required claim key=values (native XML, see above) |
| `token_cache_lifetime` | `3600` | all | caps the validated-token cache entry TTL |

### User directory — `<token>` under `user_directories`

Maps validated tokens to provisioned ephemeral users:

```xml
<clickhouse>
    <user_directories>
        <token>
            <processor>my_idp</processor>          <!-- REQUIRED: accept only tokens validated by this processor -->

            <common_roles>                          <!-- roles granted to every token user -->
                <reader/>
            </common_roles>

            <!-- optional: rename names from the roles claim -->
            <roles_mapping>
                <map><from>idp-admins</from><to>ch_admin</to></map>
                <map><from>idp-analysts</from><to>ch_analyst</to></map>
            </roles_mapping>

            <default_profile>readonly</default_profile>

            <!-- optional IP allowlist for provisioned users (users.xml <networks> shape) -->
            <networks>
                <ip>10.0.0.0/8</ip>
                <host>app.internal</host>
                <host_regexp>.*\.internal$</host_regexp>
            </networks>
        </token>
    </user_directories>
</clickhouse>
```

| key | default | meaning |
|---|---|---|
| `processor` | **required** | the directory accepts only tokens validated by this `token_processors` entry |
| `common_roles` | none | roles granted to every provisioned user |
| `roles_mapping` | none | optional `<map><from>/<to>` list; renames names from the roles claim |
| `default_profile` | none | settings profile for provisioned users |
| `networks` | any host | IP allowlist (`ip` / `host` / `host_regexp` children) |

Role handling is intentionally simple: read the role names from the token's
`roles_claim`, optionally rename them via `roles_mapping` (unmapped names pass through
unchanged), add `common_roles`, and grant the ones that already exist as ClickHouse roles.

## To implement

- **Layer 2B.2 — `authenticateImpl` body.** First, route: return `nullopt` unless the
  credential's validating-processor matches this directory's `<processor>` (this is
  how `MultipleAccessStorage`'s try-each-in-order loop picks the right directory, and
  how a directory is scoped to one IdP). Then provision from the already-validated
  credential (trust it; provision directly): create the user named `getUserName` in the
  internal store, apply `default_profile` and the `networks` allowlist, set
  `valid_until` (2B.4), and return the `AuthResult`.
- **Layer 2B.3 — role mapping.** `authenticateImpl` takes the role names the processor
  put on the credential, optionally renames them via `roles_mapping`, adds
  `common_roles`, resolves the names to role UUIDs, and grants the ones that exist
  (plus the settings profile) to the provisioned user — at create and on each re-login.
- **Layer 2B.4 — session expiry over time (set `valid_until`).** Reuse ClickHouse's
  existing per-query re-check: `TCPHandler` calls `Session::checkIfUserIsStillValid`
  on every query (`TCPHandler.cpp:625`), which throws `USER_EXPIRED` once
  `now > user_authenticated_with.getValidUntil()` (`Session.cpp:412`). Set
  `valid_until` at provisioning and that check enforces token expiry.
  - **Why it matters:** a default-constructed `AuthenticationData(AuthenticationType::JWT)`
    has `valid_until == 0`, which means "no expiry" — so without setting it, a native
    TCP session would outlive the token's `exp`. (HTTP re-validates each request, so it
    already tracks expiry.)
  - **Fix at provisioning time** — stamp `valid_until` from the token's expiry:
    ```cpp
    AuthenticationData auth_data(AuthenticationType::JWT);
    if (const auto expires_at = token_credentials.getExpiresAt())
        auth_data.setValidUntil(std::chrono::system_clock::to_time_t(*expires_at));
    // ... AuthResult{ .authentication_data = std::move(auth_data), ... }
    ```
  - **Use the real `exp`:** set `valid_until` from the token's **actual** `exp`. 2A.4
    bounds the cache TTL internally, so `getExpiresAt()` carries that real `exp`.
- **Layer 2A.1 — validation dispatch.** The `checkTokenCredentials` body: consult
  `TokenAuthCache`, otherwise try the processors in config-declaration order (first to
  validate wins), populate the credential (including which processor validated it),
  and prime the cache.
- **Layer 2A.2 — JWKS processor verify.** `resolveAndValidate`: resolve the signing
  key via `JWKSProvider`, verify signature, enforce `iss`/`aud`/`typ`/`exp`, match
  `<claims>`, extract username + role names (from `roles_claim`).
- **currentUser / row-policy interaction**, quotas/profiles for provisioned users.
```
