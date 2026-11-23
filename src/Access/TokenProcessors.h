#pragma once

#include <Access/Credentials.h>
#include <IO/ConnectionTimeouts.h>
#include <Poco/Util/AbstractConfiguration.h>

#if USE_JWT_CPP
#include <Access/Common/JWKSProvider.h>
#include <jwt-cpp/jwt.h>
#include <jwt-cpp/traits/kazuho-picojson/traits.h>
#endif

namespace DB
{

class RemoteHostFilter;

namespace ErrorCodes
{
extern const int NOT_IMPLEMENTED;
}

class ITokenProcessor
{
public:
    explicit ITokenProcessor(const String & processor_name_,
                             UInt64 token_cache_lifetime_,
                             const String & username_claim_ = "sub",
                             const String & groups_claim_ = "groups")
    : processor_name(processor_name_), token_cache_lifetime(token_cache_lifetime_), username_claim(username_claim_), groups_claim(groups_claim_) {}
    virtual ~ITokenProcessor() = default;

    virtual bool resolveAndValidate(TokenCredentials &) const
    {
        throw Exception(ErrorCodes::NOT_IMPLEMENTED, "Not implemented for ITokenProcessor interface");
    }

    UInt64 getTokenCacheLifetime() const { return token_cache_lifetime; }
    String getProcessorName() const { return processor_name; }

    static std::unique_ptr<DB::ITokenProcessor> parseTokenProcessor(
            const Poco::Util::AbstractConfiguration & config,
            const String & prefix,
            const String & processor_name);

protected:
    const String processor_name;
    const UInt64 token_cache_lifetime;
    const String username_claim;
    const String groups_claim;
};

#if USE_JWT_CPP

class JwksJwtProcessor : public ITokenProcessor
{
public:
    explicit JwksJwtProcessor(const String & processor_name_,
                              UInt64 token_cache_lifetime_,
                              const String & username_claim_,
                              const String & groups_claim_,
                              const String & expected_issuer_,
                              const String & expected_audience_,
                              const String & expected_typ_,
                              bool allow_no_expiration_,
                              const String & claims_,
                              size_t verifier_leeway_,
                              std::shared_ptr<IJWKSProvider> provider_);

    explicit JwksJwtProcessor(const String & processor_name_,
                              UInt64 token_cache_lifetime_,
                              const String & username_claim_,
                              const String & groups_claim_,
                              const String & expected_issuer_,
                              const String & expected_audience_,
                              const String & expected_typ_,
                              bool allow_no_expiration_,
                              const String & claims_,
                              size_t verifier_leeway_,
                              const String & jwks_uri_,
                              size_t jwks_cache_lifetime_,
                              const ConnectionTimeouts & timeouts_)
                              : JwksJwtProcessor(processor_name_,
                                                 token_cache_lifetime_,
                                                 username_claim_,
                                                 groups_claim_,
                                                 expected_issuer_,
                                                 expected_audience_,
                                                 expected_typ_,
                                                 allow_no_expiration_,
                                                 claims_,
                                                 verifier_leeway_,
                                                 std::make_shared<JWKSClient>(jwks_uri_, jwks_cache_lifetime_, timeouts_)) {}

    bool resolveAndValidate(TokenCredentials & credentials) const override;

private:
    const String claims;
    const String expected_issuer;
    const String expected_audience;
    /// Required JWT `typ` header (RFC 8725 §3.11). Empty = no enforcement.
    const String expected_typ;
    const bool allow_no_expiration;
    /// Verifier is built fresh per call inside `resolveAndValidate` (it depends
    /// on the current JWT's `kid` -> JWKS-resolved key, which can rotate). A
    /// local-per-call verifier also makes the function thread-safe so callers
    /// can invoke it without holding the global `ExternalAuthenticators::mutex`.
    std::shared_ptr<IJWKSProvider> provider;
    const size_t verifier_leeway;
};

#endif

}
