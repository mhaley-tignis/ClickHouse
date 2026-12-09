# JWT Authentication rebuild — implementation notes

Built from `JWT_AUTH_HANDOFF.md` (authoritative) and the sibling patterns it names
(`LDAPAccessStorage`, the LDAP/Kerberos/HTTP parsers in `ExternalAuthenticators`,
`MemoryAccessStorage`). **Not compiled or run** — the toolchain is unavailable here. This
file records everything that needs a compile/test pass to confirm, plus design choices
where the handoff left latitude.

## What was built

- **Layer 2A — validation**
  - `TokenCredentials`: added a validating-processor marker (`getProcessorName` /
    `setProcessorName`) per the handoff (`src/Access/Credentials.h`).
  - `src/Access/TokenProcessors.{h,cpp}`: `ITokenProcessor` interface + `JwksJwtProcessor`
    (`resolveAndValidate`): JWKS signature verification, `iss`/`aud`/`typ`/`exp`/`crit`
    checks, username + roles extraction. Extra `<claims>` are parsed once at construction as
    JSON literals (via `picojson`, strict whole-value parse — malformed → `INVALID_CONFIG_PARAMETER`,
    processor skipped/fail-closed) and registered on the verifier with `with_claim`, so they are
    checked by JSON type **and** value in the same pass as the signature. String claim values
    must be quoted in config (`<x>"engineering"</x>`); `true`/`42` are boolean/number.
  - `src/Access/ExternalAuthenticators.{h,cpp}`: `checkTokenCredentials` (dispatch + cache
    priming), `parseTokenProcessor` (anonymous-namespace free function), and the
    `token_processors` config loop in `setConfiguration`.
- **Layer 2B — provisioning**
  - `src/Access/TokenAccessStorage.{h,cpp}`: the `<token>` user directory, modeled on
    `LDAPAccessStorage` (composes a `MemoryAccessStorage`). Routing by processor,
    role mapping + common roles, `default_profile`, `networks`, and `valid_until`.
- **CREATE USER guard**: `AuthenticationData::fromAST` now rejects
  `IDENTIFIED WITH jwt` (`src/Access/AuthenticationData.cpp`), making the settled
  "provisioned, not declared" invariant true at CREATE/ALTER time (previously only
  `SHOW CREATE USER` threw, via `toAST`).
- **HTTP entry point**: changed `const auto token_credentials` to `auto` so the
  populate-in-place contract is well-defined (see "const-ref contract" below).
- Docs: `docs/en/operations/external-authenticators/tokens.md` (+ `index.md` link).
- Tests: `tests/queries/0_stateless/04326_create_user_jwt_rejected.sql` (runnable) and
  `tests/integration/test_token_authentication/` (needs deps — see below).

## Needs a compile check

- **jwt-cpp claim API.** The `contrib/jwt-cpp` submodule is not checked out here, so the
  exact accessor names used in `TokenProcessors.cpp` were taken from the public jwt-cpp
  API and the in-tree client usage (`get_payload_claim(...).as_integer()`): `jwt::decode`,
  `has_header_claim`, `has_type`/`get_type`, `has_expires_at`/`get_expires_at`,
  `has_payload_claim`/`get_payload_claim`, `has_key_id`/`get_key_id`,
  `has_algorithm`/`get_algorithm`, `jwks.has_jwk`/`get_jwk`, `jwk.get_x5c_key_value`,
  `get_key_type`, `has_jwk_claim`/`get_jwk_claim`, `claim.as_string`/`as_array`,
  `jwt::helper::convert_base64_der_to_pem`, `create_public_key_from_rsa_components`,
  `jwt::verify()` / `allow_algorithm` / `leeway` / `with_issuer` / `with_audience` /
  `verify`, and `jwt::base::decode`/`pad<base64url>`. Confirm each exists in the pinned
  commit (`a6927cb`). In particular `basic_claim::as_array()` and the
  `picojson::value::is<>/get<>` element accessors.
- **EC/RSA key construction** now uses jwt-cpp's own
  `helper::create_public_key_from_ec_components(crv, x, y)` and
  `create_public_key_from_rsa_components(n, e)` (both verified present in the pinned
  jwt-cpp at `include/jwt-cpp/jwt.h`, under `#ifndef JWT_DISABLE_BASE64`, which the
  ClickHouse build does not define — it only sets `PICOJSON_USE_LOCALE=0`/`PICOJSON_USE_INT64`).
  The earlier hand-rolled `OSSL_PARAM`/`EVP_PKEY_fromdata` EC reconstruction was removed, so
  TokenProcessors.cpp no longer includes any `openssl/*` headers.
- **`jwt::verifier<jwt::default_clock, JWTTraits>`** is used as the parameter type of the
  `applyAlgorithm` helper; confirm that is the exact type `jwt::verify()` returns.

## Design choices / assumptions to confirm

- **const-ref contract.** `checkTokenCredentials(const TokenCredentials &)` matches the
  handoff's proposed signature and the fixed call sites, but it must *populate* the
  credential, so it `const_cast`s. The TCP entry point already passed a non-`const`
  object; the HTTP entry point was changed from `const auto` to `auto` so the cast
  targets a genuinely non-const object (otherwise it would be UB). If the signature is
  later changed to a non-const ref, drop the cast.
- **Config order.** First-wins processor selection relies on Poco `config.keys()`
  returning children in XML document order. This holds for Poco's XML configuration;
  confirm it is not reordered by the config preprocessor/merge.
- **Cache vs. real expiry.** `TokenAuthCache::Entry` stores a single `expires_at`, already
  clamped to `min(token exp, now + token_cache_lifetime)`. On a *fresh* validation the
  credential carries the token's real `exp` (so `valid_until` = real `exp`). On a *cache
  hit* only the clamped value is available, so `valid_until` is then the clamped value
  (never later than real `exp` — fail-safe, but a very long-lived token re-capped to
  `token_cache_lifetime` on cache hits). This is inherent to the one-field `Entry` building
  block; flagged in case a second field (real exp) is wanted.
- **No role-change subscription.** Unlike `LDAPAccessStorage`, `TokenAccessStorage` does
  not subscribe to `Role` create/rename/drop events. Grants are rebuilt from scratch on
  every login, so a role created *after* a user was provisioned applies on the next login
  (within `token_cache_lifetime`), not immediately to a live session. Simpler and matches
  the handoff's role description; revisit if immediate propagation is required.
- **`SHOW CREATE USER` on a provisioned user** calls `AuthenticationData::toAST`, which
  throws for `JWT` ("available only in ClickHouse Cloud"). This is pre-existing and out of
  the Layer 2 scope; a provisioned token user is still visible via `SHOW USERS` /
  `system.users`. Left as-is.
- **`jwks_cache_lifetime` units.** Passed (in seconds) to `JWKSClient`'s constructor
  parameter named `refresh_ms_`; the building block actually compares it as seconds
  (`duration<double>` default). Behavior is correct; the parameter name is misleading (in
  the pre-existing building block, not changed here).
- **recursive mutex.** `TokenAccessStorage` uses a recursive mutex because
  `access_control.find<Role>()` re-enters this storage's `findImpl` while the lock is held
  (same reason as `LDAPAccessStorage`).

## Integration test dependencies

`tests/integration/test_token_authentication/` needs `pyjwt` and `cryptography` in the
integration-test image. It generates `configs/token_processors.xml` at import time (a
generated artifact, not committed). If those pip packages are not already present, add
them to the integration requirements.


### Other Notes

Linux build in docker:
```
docker run --rm --platform linux/arm64 --network=host \
  --volume .:/ClickHouse --workdir /ClickHouse \
  --volume clickhouse_ccache_linux:/ccache --env CCACHE_DIR=/ccache \
  clickhouse/binary-builder \
  bash -c "cmake -S . -B build_linux -G Ninja -DCMAKE_BUILD_TYPE=Release && \
            ninja -C build_linux clickhouse"
```

Integration tests
```
python -m ci.praktika run "integration" --test test_token_authentication
```
