#pragma once

#include <Access/TokenProcessors.h>
#include <Access/Credentials.h>
#include <Access/GSSAcceptor.h>
#include <Access/HTTPAuthClient.h>
#include <Access/LDAPClient.h>
#include <Access/TokenAuthCache.h>
#include <Interpreters/ClientInfo.h>
#include <base/defines.h>
#include <base/extended_types.h>
#include <base/types.h>

#include <Poco/URI.h>

#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>


namespace Poco
{
    class Logger;

    namespace Util
    {
        class AbstractConfiguration;
    }
}

namespace DB
{

class SettingsChanges;

class ExternalAuthenticators
{
public:
    void reset();
    void setConfiguration(const Poco::Util::AbstractConfiguration & config, LoggerPtr log);

    // The name and readiness of the credentials must be verified before calling these.
    bool checkLDAPCredentials(const String & server, const BasicCredentials & credentials,
        const LDAPClient::RoleSearchParamsList * role_search_params = nullptr, LDAPClient::SearchResultsList * role_search_results = nullptr) const;
    bool checkKerberosCredentials(const String & realm, const GSSAcceptorContext & credentials) const;
    bool checkHTTPBasicCredentials(const String & server, const BasicCredentials & credentials, const ClientInfo & client_info, SettingsChanges & settings) const;

    /// Validates `credentials` against the configured token processors and, on
    /// success, stamps the resolved user/roles/expiry onto `credentials` and
    /// populates the token cache. `processor_name` optionally pins validation to a
    /// single processor (a `<token>` directory's `<processor>`); empty means try all
    /// in configured order, first to accept wins. A cache hit is honored only when it
    /// agrees with the pin, so an entry primed under one processor can never satisfy
    /// a request pinned to another -- which is why the unpinned pre-user-lookup call
    /// from the bearer entry points can safely prime: the authoritative per-directory
    /// pinned validation that follows re-validates and corrects any mismatch.
    bool checkTokenCredentials(const TokenCredentials & credentials,
                               const String & processor_name = "") const;

    GSSAcceptorContext::Params getKerberosParams() const;

private:
    HTTPAuthClientParams getHTTPAuthenticationParams(const String& server) const;

    struct LDAPCacheEntry
    {
        UInt128 last_successful_params_hash = 0;
        std::chrono::steady_clock::time_point last_successful_authentication_timestamp;
        LDAPClient::SearchResultsList last_successful_role_search_results;
    };

    using LDAPCache = std::unordered_map<String, LDAPCacheEntry>; // user name   -> cache entry
    using LDAPCaches = std::map<String, LDAPCache>;               // server name -> cache
    using LDAPParams = std::map<String, LDAPClient::Params>;      // server name -> params

    mutable std::mutex mutex;
    LDAPParams ldap_client_params_blueprint TSA_GUARDED_BY(mutex) ;
    mutable LDAPCaches ldap_caches TSA_GUARDED_BY(mutex) ;
    std::optional<GSSAcceptorContext::Params> kerberos_params TSA_GUARDED_BY(mutex) ;
    std::unordered_map<String, HTTPAuthClientParams> http_auth_servers TSA_GUARDED_BY(mutex) ;
    /// Ordered (std::map, not unordered_map) so that the auto-discovery
    /// dispatch order in `checkTokenCredentials` is deterministic across
    /// process runs. Without an ordering, the iteration order of
    /// `unordered_map` is implementation-defined and may differ run-to-run
    /// or after rehashing -- which means the same unpinned token can be
    /// validated by processor A in one run and processor B in another,
    /// producing different cached identities, different role mappings (each
    /// processor has its own `groups_claim`), and surprising debugging
    /// outcomes. Alphabetical-by-name order makes "first to succeed wins"
    /// stable and predictable from configuration alone.
    ///
    /// `shared_ptr` so callers can snapshot the relevant processor pointer
    /// (or the whole map) under the mutex, RELEASE the mutex, and run the
    /// expensive crypto verify without serializing the entire auth
    /// subsystem behind a single attacker-driven RSA verify (M-20). Cheap:
    /// processor count is tiny, snapshot is shared_ptr copies.
    mutable std::map<String, std::shared_ptr<ITokenProcessor>> token_processors TSA_GUARDED_BY(mutex) ;

    /// Bounded cache of successfully-authenticated tokens. Self-locking and not
    /// guarded by `mutex`. Its `find` is the single place the per-entry TTL is
    /// enforced, so no lookup can serve an expired token.
    TokenAuthCache token_cache;

    /// Validates the credentials with the given processor. On success, mutates
    /// `credentials` (user name, groups, effective expires_at) and returns true.
    /// Does NOT write the token cache -- caching is the responsibility of the caller.
    ///
    /// MUST be called WITHOUT holding `mutex`: this is the expensive crypto
    /// path (M-20). The processor must be passed by `shared_ptr` so it
    /// outlives a concurrent config reload that resets `token_processors`.
    bool checkCredentialsAgainstProcessor(const ITokenProcessor & processor,
                                          TokenCredentials & credentials) const;

    /// Writes the per-token cache entry. Must be called only after processor
    /// validation has accepted the token.
    /// `token_cache` is self-locking, so this does not require `mutex`.
    void primeTokenCache(const ITokenProcessor & processor,
                         const TokenCredentials & credentials) const;

    void resetImpl() TSA_REQUIRES(mutex);
};

void parseLDAPRoleSearchParams(LDAPClient::RoleSearchParams & params, const Poco::Util::AbstractConfiguration & config, const String & prefix);

}
