# JWT parity gaps — self-hosted token auth vs. the Cloud/Enterprise doc

Working checklist comparing what we built (the self-hosted `token_processors` + `<token>`
user directory) against the Cloud/Enterprise JWT authenticator. Both are now documented in
`docs/concepts/features/security/external-authenticators/jwt.mdx`, which has been split into
**Cloud** and **Self Managed** subsections and marks Cloud-only features with
`<CloudOnlyBadge/>`. (The standalone `tokens.md` was folded into `jwt.mdx` and removed.)

`jwt.mdx`'s Cloud path is a *richer* implementation. Many gaps below are intentional scope
differences — several are now explicitly badged Cloud-only in the doc; a few have practical
consequences within our self-managed scope. Each item notes the doc reference, what ours does
today, and the decision to make. (Doc line numbers below are approximate — the file is being
actively edited.)

Legend: **[P1]** act within our scope · **[P2]** consider · **[scope]** larger Cloud
feature, likely out of scope · **[ok]** already consistent (reference only).

---

## Behavioral differences (we implemented it differently)

- [x] **[P1] Username format / collisions.** ~~Ours used the raw `username_claim` value,
  which could collide with a declared user or another directory's user.~~ **Done:**
  `TokenAccessStorage::authenticateImpl` now names the provisioned user
  `jwt:<processor>:<subject>`, so it cannot collide with a `users.xml` user or a user from a
  different token directory, and it distinguishes identical subjects across IdPs. (We do not
  add a Cloud-style `<claims_hash>` — our model refreshes one user per identity on each login
  rather than minting a distinct user per role-set.) Covered by
  `test_valid_token_provisions_user` / `test_string_claim_matches`.

- [x] **[P2] UUID stability.** ~~Ours used a random UUID, unstable across restarts.~~ **Done:**
  the UUID is now derived deterministically from the namespaced name via
  `UsersConfigParser::generateID` (the same MD5 `(type, name)` scheme used for config-defined
  entities), so the same identity keeps one UUID across re-logins and restarts; re-login
  refreshes in place via `insert(id, …, replace_if_exists=true)`. Covered by
  `test_stable_uuid_and_name_across_relogin`. (This also unblocks #10 below, though
  per-UUID *persistent* assignment still requires the user to be resident.)

- [x] **[P2] Required-claims set.** ~~Ours required only the username claim; `exp` was
  optional via `allow_no_expiration`, and `iss`/`aud` were enforced only if configured.~~
  **Done (except `iat`):** removed `allow_no_expiration` so `exp` is **always required**;
  made `expected_issuer`/`expected_audience` **mandatory config** (processor rejected at
  startup if unset), so `iss`/`aud` must be present and match. `sub` (username claim) was
  already required. `iat` is intentionally left out for now — see #7. Covered by
  `test_missing_exp_is_rejected` / `test_missing_issuer_is_rejected` /
  `test_missing_audience_is_rejected` (plus the existing wrong-iss/wrong-aud tests).

- [ ] **[P2] Per-directory vs. per-user scoping.** Doc frames networks as per-provider and
  profiles/quotas as per-UUID-persistent. Ours: `<networks>` and `<default_profile>` live on
  the `<token>` directory and apply to every provisioned user. Decide: document as-is, or add
  per-user granularity.

## Described in the doc but NOT implemented

- [x] **[scope] `clickhouse:grants` claim.** Inline `GRANT` fragments carried in the token.
  We implement only `roles_claim`. **Resolved as scope:** `jwt.mdx` now badges the Grants
  claim `<CloudOnlyBadge/>` (Optional claims table), so this is explicitly Cloud-only.

- [x] **[scope] Permission limit / intersection.** `effective_rights = permission_limit ∩
  (grants ∪ roles)`. We have no cap. **Resolved as scope:** `jwt.mdx` now documents the
  Self-Managed access rule as `effective_rights = token_roles` (Access rights → Self Managed),
  so the intersection/limit is explicitly Cloud-only.

- [ ] **[P2] `iat` freshness / replay prevention.** Track the most-recent `iat` per identity
  and reject older tokens. Not implemented. `jwt.mdx` now badges the Token freshness section
  `<CloudOnlyBadge/>`, so it is documented as Cloud-only — but we scoped a **self-managed**
  version (strict reject: `iat < stored` → reject; `==` allowed; `>` advances). Keep as a
  candidate. (jwt-cpp already rejects a future `iat` and enforces `nbf`/`exp` via `leeway`;
  only the stored-`iat` comparison is missing.)

- [ ] **[P1] Background GC / `gc_interval`.** No GC task: expired token users are never
  removed from `MemoryAccessStorage`; `valid_until` only blocks authentication, so stale
  entities accumulate and stay visible in `system.users`. **Doc mismatch:** `jwt.mdx`'s
  "Lifetime and garbage collection" section is **not** badged Cloud-only and claims a GC task
  (`gc_interval`, default 5 min) runs — which is untrue for self-managed today. Resolve by
  either implementing GC (`ThreadFromGlobalPool` + CV-wait loop, stop in `shutdown()`; see the
  design notes) **or** badging that section Cloud-only.

- [x] **[scope] `SQL SECURITY DEFINER` shadow user** (`<name>:definer`). A DEFINER view by a
  token user gets a persistent shadow definer. Not implemented. **Resolved as scope:** the
  "SQL SECURITY DEFINER views" section in `jwt.mdx` is now badged `<CloudOnlyBadge/>`.

- [ ] **[P2] Persistent access assignments by UUID.** Assign profiles/quotas/row policies by
  the stable UUID. **Partially unblocked** now that our UUID is deterministic (#2): an
  assignment made to the UUID re-applies when the same identity is re-provisioned. Caveat: the
  user entity is in-memory/ephemeral (no resident entity between logins/after restart until
  re-login), and the example in `jwt.mdx` still uses the Cloud username form
  `JWT::<sub>::<hash>` rather than our `jwt:<processor>:<sub>`.

- [ ] **[P2] Interserver / distributed-query forwarding.** The token is carried in the
  interserver protocol and re-authenticated per shard. Ours does **not** forward the bearer
  token to secondary shards — distributed queries by a token user aren't covered. `jwt.mdx`'s
  Interserver section currently describes the Cloud behavior; decide: forward + re-validate per
  shard (deterministic UUID from #2 makes each shard derive the same user), or document the
  limitation for self-managed.

## Cloud-only (out of scope for the self-hosted feature)

- [ ] **[scope]** Cloud built-in authenticator (`iss=ClickHouse`, aud=service UUID,
  permission limit = `default_role`+`default`). `jwt.mdx` §219–231.
- [ ] **[scope]** OAuth2 device-code `--login`, custom-IdP OIDC discovery, Entra examples.
  `jwt.mdx` §188–217 (client-side; the `--jwt` and HTTP-Bearer paths we do support).
- [ ] **[scope]** Cloud-console provider configuration UI and Enterprise gating.
  `jwt.mdx` §233–246.

## Already consistent (reference only)

- [ok] `alg` support matches for `RS256` + `ES256`/`ES384`/`ES512` (`jwt.mdx` 34, 245); we
  also support `RS384`/`RS512`.
- [ok] `nbf` is enforced (`jwt.mdx` 47) via jwt-cpp's default verifier checks.
- [ok] `jti` accepted-but-unused (`jwt.mdx` 48) matches ours.
- [ok] `CREATE USER ... IDENTIFIED WITH jwt` raises (`jwt.mdx` 14, 139, 257) — our
  `fromASTImpl` guard.
- [ok] Storage in-memory / not backed up, `ALTER`/`DROP USER` unsupported (read-only) — match.

## Documentation accuracy — `jwt.mdx` self-managed sections still to reconcile

Sections not yet split for self-managed (still describe Cloud behavior) — review-only, for the
doc, not the implementation:

- [ ] **Overview (flow steps).** Step 3 lists `iat` among verified-required claims (we don't
  require `iat`); step 4 describes grants + permission-limit intersection (Cloud-only); step 5
  says a background GC removes the user (not done self-managed). Needs a self-managed caveat.
- [ ] **Required claims table.** Lists `iat` as required ("prevent replay") — not required
  self-managed. Also `alg` lists `RS256` + EC; we additionally accept `RS384`/`RS512`.
- [x] **Identity and naming.** **Done:** `jwt.mdx` now has a Self Managed subsection
  documenting `jwt:<processor>:<subject>` (stable, no `claims_hash`, namespaced) with a
  deterministic UUID stable across re-logins/restarts.
- [ ] **Differences table.** For self-managed: "Username: volatile" → ours is stable;
  "capped by permission limit" → not capped. ("Default roles: Configurable per provider" is
  accurate — `common_roles` is set on the `<token>` directory, which pins one processor, and
  all granted roles are active by default since `default_roles = AllTag`.)

## Note: our validation surface is a superset

Features we have that the Cloud path doesn't mention: `expected_typ` (RFC 8725), `crit`-header
rejection, `verifier_leeway`, static JWKS (`jwt_static_jwks`), `token_cache_lifetime`,
per-processor JWKS timeouts, `<remote_url_allow_hosts>` gating, `roles_mapping` /
`common_roles`, and `RS384`/`RS512`. So on validation we're ahead; the gaps above are all on
the identity/provisioning side.
