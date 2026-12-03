#pragma once

#include <Common/CacheBase.h>
#include <base/types.h>

#include <chrono>
#include <optional>
#include <set>


namespace DB
{

/// Bounded cache of successfully-authenticated access tokens.
///
/// Encapsulates the one correctness rule that every reader must honor: an entry
/// is only valid until its `expires_at`. The underlying cache policy (SLRU)
/// bounds memory by evicting the least-recently-used entry when full, but -- like
/// every `CacheBase` policy -- it does NOT check expiry on read. Centralizing the
/// check in `find` means no consumer can accidentally serve an expired token:
/// `find` returns an entry only if it is still within its TTL, and evicts it
/// otherwise.
class TokenAuthCache
{
public:
    struct Entry
    {
        String user_name;
        std::set<String> external_roles;
        /// Name of the token processor that produced this entry.
        String processor_name;
        /// Absolute expiry, already clamped to min(token's own exp, processor cache lifetime).
        std::chrono::system_clock::time_point expires_at;
    };

    TokenAuthCache();

    /// Returns the cached entry for `token` iff it is present AND not past its
    /// `expires_at`. A stale hit is removed and reported as a miss, so callers
    /// never observe an expired entry.
    std::optional<Entry> find(const String & token) const;

    /// Inserts or replaces the entry for `token`.
    void add(const String & token, Entry entry) const;

    void clear();

private:
    struct EntryWeight
    {
        size_t operator()(const Entry & entry) const;
    };

    /// Token string -> entry. The token is the whole key; nothing about expiry
    /// lives in the key because no policy consults it (the TTL check is `find`'s job).
    using Cache = CacheBase<String, Entry, std::hash<String>, EntryWeight>;
    mutable Cache cache;
};

}
