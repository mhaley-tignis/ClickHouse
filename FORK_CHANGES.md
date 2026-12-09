# Fork changes to upstream code

This file tracks changes made to **upstream ClickHouse source** (code not introduced by
this fork's own feature work) that were necessary to make the fork build or behave correctly.

Changes to files that this fork itself added — for example the JWT/token authentication
feature — are **not** recorded here; this log is only for edits to pre-existing upstream
files, so the fork's divergence from upstream is explicit and easy to review, port, or
upstream as standalone pull requests.

Each entry records: what changed, why, whether it is a workaround or a genuine latent
upstream bug, and whether it is a candidate to submit upstream.

---

## 2026-12-04 — Contain `krb5` `TRUE`/`FALSE` macro leak in `GSSAcceptor.h`

**File changed:** `src/Access/GSSAcceptor.h`

**Change:** Added `#undef TRUE` and `#undef FALSE` immediately after the GSSAPI includes,
inside the `#if USE_KRB5` guard.

**Why:** `GSSAcceptor.h` includes `<gssapi/gssapi_krb5.h>`, which transitively includes
`krb5.h`. That header defines `TRUE` and `FALSE` as C preprocessor macros. Any translation
unit that includes both `GSSAcceptor.h` (directly or via `Access/ExternalAuthenticators.h`)
**and** a header with enumerators named `TRUE`/`FALSE` fails to compile, because the macros
rewrite the enumerators. The specific collision was with
`enum class RPNEvaluationIndexUsefulnessState` in `src/Storages/MergeTree/MergeTreeIndices.h`,
which declares members `TRUE` and `FALSE`.

**How this fork triggered it:** The token-authentication work added a call to
`getExternalAuthenticators` in `src/Server/TCPHandler.cpp`, which required including
`Access/ExternalAuthenticators.h`. `TCPHandler.cpp` also pulls in the `MergeTree` storage
headers (via `StorageReplicatedMergeTree.h`), so for the first time both the `krb5` macros
and the colliding enum appeared in one translation unit. The sibling file
`src/Server/HTTP/authenticateUserByHTTP.cpp` includes the same auth header but does not pull
in `MergeTree` headers, which is why only `TCPHandler.cpp` broke.

**Classification:** Genuine latent upstream bug (a C library leaking `TRUE`/`FALSE` macros
into every C++ includer), not a problem with this fork's own code. It was simply dormant
upstream because no existing translation unit happened to combine the two headers.

**Safety:** The Kerberos implementation (`src/Access/GSSAcceptor.cpp`,
`src/Access/ExternalAuthenticators.cpp`) uses the GSSAPI symbols (`GSS_C_*`, `OM_uint32`)
and never the bare `TRUE`/`FALSE` macros, so removing them breaks nothing.

**Upstream candidate:** Yes. This is a clean, self-contained fix that would reduce the fork's
diff and is worth submitting as a standalone pull request.
