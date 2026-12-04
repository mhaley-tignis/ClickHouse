"""Integration test for self-hosted, server-side JWT (bearer token) authentication.

An RSA keypair is generated once at import time; its public half is published to the
server as a static JWKS (`jwt_static_jwks` processor), and the private half signs the
JWTs the test presents. A `<token>` user directory maps validated tokens to provisioned
ephemeral users, applying role mapping and common roles.

Requires `pyjwt` and `cryptography` in the integration-test image.
"""

import base64
import json
import os
import shlex
import time

import jwt  # PyJWT
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from helpers.cluster import ClickHouseCluster

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))

KID = "test-key-1"
ISSUER = "https://idp.example.com/"
AUDIENCE = "clickhouse"
TOKEN_CACHE_LIFETIME = 2  # seconds; kept short so expiry/eviction is observable


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# One keypair for the whole module: the server trusts the public half, the test signs
# with the private half.
_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_private_pem = _private_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode()
_public_numbers = _private_key.public_key().public_numbers()
_JWKS = {
    "keys": [
        {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": KID,
            "n": _b64url_uint(_public_numbers.n),
            "e": _b64url_uint(_public_numbers.e),
        }
    ]
}


def _write_processor_config():
    """Generate the server config before `add_instance` captures it."""
    path = os.path.join(SCRIPT_DIR, "configs", "token_processors.xml")
    xml = f"""<clickhouse>
    <token_processors>
        <my_idp>
            <type>jwt_static_jwks</type>
            <static_jwks>{json.dumps(_JWKS)}</static_jwks>
            <expected_issuer>{ISSUER}</expected_issuer>
            <expected_audience>{AUDIENCE}</expected_audience>
            <username_claim>sub</username_claim>
            <roles_claim>clickhouse:roles</roles_claim>
            <claims>
                <email_verified>true</email_verified>        <!-- boolean literal -->
                <department>"engineering"</department>       <!-- quoted string literal -->
            </claims>
            <token_cache_lifetime>{TOKEN_CACHE_LIFETIME}</token_cache_lifetime>
        </my_idp>
    </token_processors>
    <user_directories>
        <token>
            <processor>my_idp</processor>
            <common_roles>
                <token_common_role/>
            </common_roles>
            <roles_mapping>
                <map><from>idp-admins</from><to>ch_admin</to></map>
            </roles_mapping>
            <default_profile>token_readonly</default_profile>
        </token>
    </user_directories>
</clickhouse>
"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(xml)


_write_processor_config()

cluster = ClickHouseCluster(__file__)
instance = cluster.add_instance(
    "node",
    main_configs=["configs/token_processors.xml"],
    user_configs=["configs/users.xml"],
    stay_alive=True,
)


def make_token(
    sub="alice",
    roles=None,
    aud=AUDIENCE,
    iss=ISSUER,
    exp_delta=3600,
    include_email_verified=True,
    department="engineering",
    kid=KID,
    key=None,
    extra=None,
):
    now = int(time.time())
    payload = {"sub": sub, "iss": iss, "aud": aud, "iat": now, "exp": now + exp_delta}
    if roles is not None:
        payload["clickhouse:roles"] = roles
    if include_email_verified:
        payload["email_verified"] = True  # JSON boolean, matching <email_verified>true</email_verified>
    if department is not None:
        payload["department"] = department  # JSON string, matching <department>"engineering"</department>
    if extra:
        payload.update(extra)
    return jwt.encode(
        payload,
        key or _private_pem,
        algorithm="RS256",
        headers={"kid": kid, "typ": "JWT"},
    )


def http_query(query, token):
    """Runs `query` over HTTP authenticated with a bearer token; returns the raw body."""
    cmd = (
        f"echo -n {shlex.quote(query)} | "
        f"curl -s -H {shlex.quote('Authorization: Bearer ' + token)} "
        f"'http://localhost:8123/' --data-binary @-"
    )
    return instance.exec_in_container(["bash", "-c", cmd])


@pytest.fixture(scope="module")
def started_cluster():
    try:
        cluster.start()
        # Roles that the token's roles map to (or the common role) must already exist.
        instance.query("CREATE ROLE IF NOT EXISTS token_common_role")
        instance.query("CREATE ROLE IF NOT EXISTS ch_admin")
        yield cluster
    finally:
        cluster.shutdown()


def test_valid_token_provisions_user(started_cluster):
    token = make_token(sub="alice", roles=["idp-admins"])
    assert http_query("SELECT currentUser()", token).strip() == "alice"


def test_roles_mapping_and_common_roles(started_cluster):
    # 'idp-admins' is renamed to 'ch_admin'; 'token_common_role' is always granted.
    token = make_token(sub="bob", roles=["idp-admins"])
    roles = http_query("SELECT arraySort(currentRoles())", token).strip()
    assert roles == "['ch_admin','token_common_role']"


def test_no_roles_claim_gets_only_common_role(started_cluster):
    token = make_token(sub="carol", roles=None)
    roles = http_query("SELECT arraySort(currentRoles())", token).strip()
    assert roles == "['token_common_role']"


def test_unknown_role_name_is_skipped(started_cluster):
    # 'idp-nonexistent' does not map and has no matching ClickHouse role; it is dropped,
    # leaving only the common role.
    token = make_token(sub="dave", roles=["idp-nonexistent"])
    roles = http_query("SELECT arraySort(currentRoles())", token).strip()
    assert roles == "['token_common_role']"


def test_wrong_audience_is_rejected(started_cluster):
    token = make_token(sub="alice", roles=["idp-admins"], aud="some-other-service")
    resp = http_query("SELECT currentUser()", token)
    assert "alice" not in resp
    assert "Authentication failed" in resp or "AUTHENTICATION_FAILED" in resp


def test_wrong_issuer_is_rejected(started_cluster):
    token = make_token(sub="alice", roles=["idp-admins"], iss="https://evil.example/")
    resp = http_query("SELECT currentUser()", token)
    assert "Authentication failed" in resp or "AUTHENTICATION_FAILED" in resp


def test_missing_required_claim_is_rejected(started_cluster):
    # The processor requires the boolean claim email_verified=true.
    token = make_token(sub="alice", roles=["idp-admins"], include_email_verified=False)
    resp = http_query("SELECT currentUser()", token)
    assert "Authentication failed" in resp or "AUTHENTICATION_FAILED" in resp


def test_string_claim_matches(started_cluster):
    # The processor requires the string claim department="engineering"; the default token
    # carries exactly that, so a valid token authenticates.
    token = make_token(sub="alice", roles=["idp-admins"], department="engineering")
    assert http_query("SELECT currentUser()", token).strip() == "alice"


def test_wrong_string_claim_is_rejected(started_cluster):
    token = make_token(sub="alice", roles=["idp-admins"], department="sales")
    resp = http_query("SELECT currentUser()", token)
    assert "Authentication failed" in resp or "AUTHENTICATION_FAILED" in resp


def test_claim_type_mismatch_is_rejected(started_cluster):
    # <email_verified>true</email_verified> is a boolean literal, so the string "true" must
    # NOT satisfy it — matching is by JSON type as well as value.
    token = make_token(sub="alice", roles=["idp-admins"], extra={"email_verified": "true"})
    resp = http_query("SELECT currentUser()", token)
    assert "Authentication failed" in resp or "AUTHENTICATION_FAILED" in resp


def test_expired_token_is_rejected(started_cluster):
    token = make_token(sub="alice", roles=["idp-admins"], exp_delta=-10)
    resp = http_query("SELECT currentUser()", token)
    assert "Authentication failed" in resp or "AUTHENTICATION_FAILED" in resp


def test_unknown_kid_is_rejected(started_cluster):
    token = make_token(sub="alice", roles=["idp-admins"], kid="no-such-key")
    resp = http_query("SELECT currentUser()", token)
    assert "Authentication failed" in resp or "AUTHENTICATION_FAILED" in resp


def test_token_signed_by_wrong_key_is_rejected(started_cluster):
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_pem = other_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    # Reuse the trusted KID but sign with a foreign key: signature verification must fail.
    token = make_token(sub="alice", roles=["idp-admins"], key=other_pem)
    resp = http_query("SELECT currentUser()", token)
    assert "Authentication failed" in resp or "AUTHENTICATION_FAILED" in resp


def test_provisioned_user_profile_is_applied(started_cluster):
    # The token directory pins <default_profile>token_readonly</default_profile> (readonly=1),
    # so a write must be refused for a provisioned user.
    token = make_token(sub="erin", roles=["idp-admins"])
    resp = http_query("CREATE TABLE should_fail (x UInt8) ENGINE = Memory", token)
    assert "READONLY" in resp or "Cannot execute query in readonly mode" in resp
