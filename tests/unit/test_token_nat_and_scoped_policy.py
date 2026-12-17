# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Security finding F-12 and two gaps found in sandbox testing.

F-12  the API function verifies each request's Cognito ID token itself instead of trusting the event's claims.
NAT   a caller whose address is a NAT gateway is linked to the workload behind it (with a strong signal only), and an
      ECS task definition that reads credentials from a secret named or tagged for the IAM user links the key to it.
POLICY the fallback draft policy takes each observed action's resources from the user's current policies, so it is not
      Resource "*" (which failed CheckNoNewAccess in the sandbox test).
"""
import base64
import hashlib
import json
import os

import pytest

from api import handler
from correlation.network_model import merge_task_ips, secret_matches_user, workloads_behind_nat
from correlation.scanners import describe_credential_secrets, secret_arn_from_value_from
from correlation.workload_model import correlate
from akm_common import token_verify as tv
from remediation import planner
from remediation.policy_tools import describe_scoping, observed_actions_policy, scope_to_existing_access
from fixtures import profile, usage

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
POOL, CLIENT = "us-east-1_TESTPOOL1", "testclient123"
ISS = f"https://cognito-idp.us-east-1.amazonaws.com/{POOL}"
NOW = 1_800_000_000
# Throwaway 2048-bit RSA test key, generated for these tests only (no other use).
N = int("26770606050073052969978485799401838027334837132673315210097148764423142015352458182043116961860423855283279647649001937653757457668832853755794678876076871386533037781539608934951631377345481465277185212996376025549316298519591949251798050155500775135520609425872975797607839863711877606386770132422647647230011914069619592953902034548625445516884868336876444422882451730706521709946431809262304891377677661443020355736288703866944780607392653539549509058982930070322091699655429533474788459706686189147178953431498650091951913296990693482095953361724693815136854244210236046248964120899501878294867619757368756374487")
D = int("8489864902951284509941450613466710431666497626767813347065919097910654800297320457994478583629202578821241195000333495158394418423013290697780438618801313683838177781276519097670548034648343481915879845994120562659520422790655646020558931205760533903240312286301538504623057871544130249647414901998448337580630142048438136614898946298757348685954618759105878404800789797255546242197643657444419206718908074353586512889547472376059852029623087944359054374225142887017738534763060721607098536132478779069792736127664052546241334032198920908012425335095415002163109098362555522724008809753151206379126601688309337807105")
E = 65537


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _sign(msg, d=D, n=N):
    k = (n.bit_length() + 7) // 8
    t = tv._SHA256_DIGEST_INFO + hashlib.sha256(msg).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def _token(claims=None, header=None, sign=True, **over):
    c = {"sub": "11111111-aaaa", "email": "alice@example.com", "cognito:groups": ["access-key-migration-operators"],
         "iss": ISS, "aud": CLIENT, "token_use": "id", "exp": NOW + 600, "iat": NOW - 10}
    c.update(claims or {})
    c.update(over)
    h = header or {"alg": "RS256", "kid": "k1"}
    body = f"{_b64(json.dumps(h).encode())}.{_b64(json.dumps(c).encode())}"
    sig = _sign(body.encode()) if sign else b"\x00" * 256
    return f"{body}.{_b64(sig)}"


def _jwks(url):
    assert url == f"{ISS}/.well-known/jwks.json"
    return {"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
                      "n": _b64(N.to_bytes(256, "big")), "e": _b64(E.to_bytes(3, "big"))}]}


@pytest.fixture(autouse=True)
def _clear_cache():
    tv._cache.clear()
    yield
    tv._cache.clear()


def _verify(token, **kw):
    return tv.verify_id_token(token, POOL, CLIENT, now=kw.pop("now", NOW), fetch=kw.pop("fetch", _jwks))


# ---------------------------------------------------------------- F-12: token verification
def test_valid_cognito_id_token_is_accepted():
    claims = _verify(_token())
    assert claims["sub"] == "11111111-aaaa" and claims["email"] == "alice@example.com"


@pytest.mark.parametrize("bad, why", [
    ({"iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_OTHER"}, "user pool"),
    ({"aud": "otherclient"}, "app client"),
    ({"token_use": "access"}, "ID token"),
    ({"exp": NOW - 3600}, "expired"),
    ({"iat": NOW + 3600}, "not valid yet"),
    ({"sub": ""}, "user ID"),
])
def test_tokens_for_another_pool_client_use_or_time_are_refused(bad, why):
    with pytest.raises(tv.TokenError, match=why):
        _verify(_token(bad))


def test_only_a_past_expiry_time_counts_as_expired():
    with pytest.raises(tv.TokenExpiredError):
        _verify(_token({"exp": NOW - 3600}))
    for exp in (None, "soon"):  # a token without a usable expiry time is refused, not "expired"
        with pytest.raises(tv.TokenError, match="no expiry time") as e:
            _verify(_token({"exp": exp}))
        assert not isinstance(e.value, tv.TokenExpiredError)


def test_a_forged_or_edited_token_is_refused():
    with pytest.raises(tv.TokenError, match="signature"):
        _verify(_token(sign=False))
    good = _token()
    h, b, s = good.split(".")
    edited = json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)))
    edited["cognito:groups"] = ["access-key-migration-approvers"]
    with pytest.raises(tv.TokenError, match="signature"):
        _verify(f"{h}.{_b64(json.dumps(edited).encode())}.{s}")


@pytest.mark.parametrize("header", [{"alg": "none", "kid": "k1"}, {"alg": "HS256", "kid": "k1"}, {"alg": "RS256"}])
def test_other_algorithms_and_missing_key_ids_are_refused(header):
    with pytest.raises(tv.TokenError, match="algorithm"):
        _verify(_token(header=header))


def test_unknown_key_and_unreachable_key_set_refuse_the_request():
    with pytest.raises(tv.TokenError, match="unknown key"):
        _verify(_token(header={"alg": "RS256", "kid": "rotated"}))

    def down(url):
        raise OSError("network down")
    tv._cache.clear()
    with pytest.raises(tv.TokenError, match="signing keys"):
        _verify(_token(), fetch=down)


def test_key_set_is_cached_and_refetched_at_most_once_a_minute_for_a_new_key():
    calls = []

    def fetch(url):
        calls.append(url)
        return _jwks(url)
    _verify(_token(), fetch=fetch)
    _verify(_token(), fetch=fetch)
    assert len(calls) == 1
    for _ in range(3):
        with pytest.raises(tv.TokenError):
            _verify(_token(header={"alg": "RS256", "kid": "new"}), fetch=fetch, now=NOW + 5)
    assert len(calls) == 1  # no refetch storm from tokens with unknown key IDs
    with pytest.raises(tv.TokenError):
        _verify(_token(header={"alg": "RS256", "kid": "new"}), fetch=fetch, now=NOW + 120)
    assert len(calls) == 2


@pytest.mark.parametrize("token", [None, "", "abc", "a.b", "a.b.c.d", "x" * 20000, "!!.@@.##"])
def test_malformed_tokens_are_refused(token):
    with pytest.raises(tv.TokenError):
        _verify(token)


def test_verification_must_be_configured():
    with pytest.raises(tv.TokenError, match="not configured"):
        tv.verify_id_token(_token(), None, CLIENT, now=NOW, fetch=_jwks)


def test_bearer_prefix_is_optional():
    assert tv.bearer_token({"Authorization": "Bearer abc"}) == "abc"
    assert tv.bearer_token({"authorization": "abc"}) == "abc"
    assert tv.bearer_token({}) == ""


def _event(token=None, claims=None, path="/config"):
    return {"httpMethod": "GET", "path": path, "headers": {"Authorization": token} if token is not None else {},
            "requestContext": {"authorizer": {"claims": claims or {}}}}


def _api_verify(token):
    return _verify(token)


def test_api_uses_the_verified_tokens_claims_not_the_events():
    tok = _token()
    forged = {"sub": "11111111-aaaa", "email": "mallory@example.com", "cognito:groups": "access-key-migration-approvers"}
    req = handler.Request(_event(tok, forged), verify=_api_verify)
    assert req.user == "alice@example.com" and req.groups == {"access-key-migration-operators"}


def test_direct_invocation_with_claims_but_no_token_is_refused():
    """The F-12 attack: lambda:InvokeFunction with hand-written claims and no token."""
    ev = _event(None, {"sub": "x", "email": "approver@example.com", "cognito:groups": "access-key-migration-approvers"})
    with pytest.raises(handler.ApiError) as e:
        handler.Request(ev, verify=_api_verify)
    assert e.value.status == 401


def test_a_token_for_another_user_than_the_gateway_claims_is_refused():
    with pytest.raises(handler.ApiError) as e:
        handler.Request(_event(_token(), {"sub": "22222222-bbbb"}), verify=_api_verify)
    assert e.value.status == 401 and "does not match" in e.value.message


def test_handler_returns_401_for_a_forged_direct_invocation(monkeypatch):
    monkeypatch.setenv("AKM_USER_POOL_ID", POOL)
    monkeypatch.setenv("AKM_USER_POOL_CLIENT_ID", CLIENT)
    monkeypatch.setattr(handler, "verify_id_token", lambda t, p, c: tv.verify_id_token(t, p, c, now=NOW, fetch=_jwks))

    class S:
        pass
    monkeypatch.setattr(handler.Settings, "load", staticmethod(lambda: S()))
    out = handler.handler(_event("forged.token.here", {"sub": "x", "cognito:groups": "access-key-migration-approvers"}), None)
    assert out["statusCode"] == 401


def test_api_stack_passes_pool_and_client_to_the_function():
    t = open(os.path.join(ROOT, "infra", "lib", "api-stack.ts")).read()
    assert "AKM_USER_POOL_ID: userPool.userPoolId" in t and "AKM_USER_POOL_CLIENT_ID: client.userPoolClientId" in t


# ---------------------------------------------------------------- NAT gateway callers and secret links
ACCT = "111122223333"
VPC = "vpc-0abc"
SVC = f"arn:aws:ecs:us-east-1:{ACCT}:service/demo/reporter"
SVC2 = f"arn:aws:ecs:us-east-1:{ACCT}:service/demo/other"
EC2 = f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-0123"
NAT_IP = "198.51.100.20"


def _index(*extra):
    idx = {NAT_IP: {"resource_type": "NAT_GATEWAY", "resource_arn": None, "workload_class": None,
                    "nat_gateway_id": "nat-01", "vpc_id": VPC, "region": "us-east-1", "scope": "PUBLIC"},
           "10.0.100.5": {"resource_type": "ECS_TASK_ENI", "resource_arn": "arn:aws:ecs:...:attachment/x",
                          "workload_class": "ECS", "eni_id": "eni-1", "vpc_id": VPC, "scope": "PRIVATE"}}
    tasks = {"10.0.100.5": {"resource_type": "ECS_SERVICE_TASK", "resource_arn": SVC, "workload_class": "ECS_FARGATE",
                            "eni_id": "eni-1", "vpc_id": None, "scope": "PRIVATE", "region": "us-east-1"}}
    for e in extra:
        tasks.update(e)
    return merge_task_ips(idx, tasks)


def test_task_addresses_keep_the_vpc_and_are_listed_behind_the_nat():
    idx = _index()
    assert idx["10.0.100.5"]["resource_arn"] == SVC and idx["10.0.100.5"]["vpc_id"] == VPC
    behind = workloads_behind_nat(idx)
    assert [w["resource_arn"] for w in behind[VPC]] == [SVC]


def test_a_workload_with_its_own_public_address_is_not_behind_the_nat():
    idx = _index({"10.0.100.9": {"resource_type": "EC2_INSTANCE", "resource_arn": EC2, "workload_class": "EC2",
                                 "vpc_id": VPC, "scope": "PRIVATE"},
                  "54.0.0.9": {"resource_type": "EC2_INSTANCE", "resource_arn": EC2, "workload_class": "EC2",
                               "vpc_id": VPC, "scope": "PUBLIC"}})
    assert [w["resource_arn"] for w in workloads_behind_nat(idx)[VPC]] == [SVC]


def _nat_usage(ua_class="ECS_FARGATE", exec_env="AWS_ECS_FARGATE"):
    return usage(callers=[{"source_ip": NAT_IP, "user_agent": f"Boto3 exec-env/{exec_env}" if exec_env else "Boto3",
                           "count": 66, "ua": {"tool": "boto3", "exec_env": exec_env, "workload_class": ua_class,
                                                "kind": "SDK_OR_CLI"}}])


def _ip_matches():
    return {NAT_IP: {"class": "KNOWN_PUBLIC", "resource_type": "NAT_GATEWAY", "resource_arn": None,
                     "nat_gateway_id": "nat-01", "vpc_id": VPC}}


def test_nat_caller_with_matching_user_agent_and_one_workload_is_explained():
    c = correlate(profile(), _nat_usage(), [], _ip_matches(), nat_workloads=workloads_behind_nat(_index()))
    assert c["primary"]["resource_arn"] == SVC
    assert "NAT_EGRESS" in {s["type"] for s in c["primary"]["signals"]}
    assert c["unattributed_callers"] == []


def test_nat_caller_with_two_candidates_is_listed_with_both_not_guessed():
    idx = _index({"10.0.101.7": {"resource_type": "ECS_SERVICE_TASK", "resource_arn": SVC2,
                                 "workload_class": "ECS_FARGATE", "vpc_id": VPC, "scope": "PRIVATE"}})
    c = correlate(profile(), _nat_usage(), [], _ip_matches(), nat_workloads=workloads_behind_nat(idx))
    assert not any(x.get("resource_arn") in (SVC, SVC2) for x in c["candidates"])
    u = c["unattributed_callers"][0]
    assert u["source_type"] == "NAT_GATEWAY" and u["nat_gateway_id"] == "nat-01"
    assert sorted(u["workloads_behind"]) == sorted([SVC, SVC2])


def test_nat_caller_without_workload_signal_is_not_assumed_even_with_one_workload():
    c = correlate(profile(), _nat_usage(ua_class=None, exec_env=None), [], _ip_matches(),
                  nat_workloads=workloads_behind_nat(_index()))
    assert len(c["unattributed_callers"]) == 1 and c["unattributed_callers"][0]["workloads_behind"] == [SVC]
    weak = [x for x in c["candidates"] if x.get("resource_arn") == SVC]
    assert weak and weak[0]["confidence"] == "LOW"


SREF = {"task_definition_arn": "arn:aws:ecs:us-east-1:111122223333:task-definition/reporter:3", "container": "app",
        "env_name": "AWS_ACCESS_KEY_ID", "value_from": "arn:aws:secretsmanager:us-east-1:111122223333:secret:app/payment-service-user-credentials-AbCdEf:AccessKeyId::",
        "services": [SVC], "secret_name": "app/payment-service-user-credentials", "secret_tags": {}}


def test_secret_named_or_tagged_for_the_user_links_the_ecs_service():
    assert secret_matches_user(SREF, "payment-service-user") == "NAME"
    assert secret_matches_user({**SREF, "secret_name": "other", "secret_tags": {"access-key-migration:access-key-user": "payment-service-user"}},
                               "payment-service-user") == "TAG"
    assert secret_matches_user(SREF, "payment-service") is None  # whole words only
    assert secret_matches_user(SREF, "service-user") is None
    assert secret_matches_user({**SREF, "secret_name": "x"}, "payment-service-user") is None
    for name in ("prod/payment-service-user", "payment-service-user_access_key", "a/b/Payment-Service-User.creds",
                 "payment-service-user-aws-credentials-v2"):
        assert secret_matches_user({**SREF, "secret_name": name}, "payment-service-user") == "NAME", name
    for name in ("payment-service-user-reader-credentials", "old-payment-service-user", "payment-service-users"):
        assert secret_matches_user({**SREF, "secret_name": name}, "payment-service-user") is None, name
    c = correlate(profile(), usage(callers=[]), [], {}, secret_refs=[SREF])
    assert c["primary"]["resource_arn"] == SVC and c["primary"]["signals"][0]["type"] == "SECRET_REFERENCE"


def test_secret_link_ranks_the_right_one_of_two_services_behind_a_nat_but_does_not_explain_the_caller():
    idx = _index({"10.0.101.7": {"resource_type": "ECS_SERVICE_TASK", "resource_arn": SVC2,
                                 "workload_class": "ECS_FARGATE", "vpc_id": VPC, "scope": "PRIVATE"}})
    c = correlate(profile(), _nat_usage(), [], _ip_matches(), nat_workloads=workloads_behind_nat(idx), secret_refs=[SREF])
    assert c["primary"]["resource_arn"] == SVC
    # The secret's tag is self-declared: the NAT caller stays unexplained until an operator confirms the workload.
    assert [u["source_ip"] for u in c["unattributed_callers"]] == [NAT_IP]


def test_secret_arn_is_taken_from_value_from_and_described_without_reading_it():
    assert secret_arn_from_value_from(SREF["value_from"]) == "arn:aws:secretsmanager:us-east-1:111122223333:secret:app/payment-service-user-credentials-AbCdEf"
    assert secret_arn_from_value_from("my-secret:AccessKeyId::") == "my-secret"
    calls = []

    class SM:
        def describe_secret(self, SecretId):
            calls.append(SecretId)
            return {"ARN": SecretId, "Name": "app/payment-service-user-credentials", "Tags": [{"Key": "team", "Value": "pay"}]}

        def get_secret_value(self, **kw):
            raise AssertionError("must never read secret values")

    class Sess:
        def client(self, *a, **kw):
            return SM()
    import correlation.scanners as sc
    orig = sc.client
    sc.client = lambda session, name, region: SM()
    try:
        refs = [dict(SREF, secret_name=None, secret_tags=None), dict(SREF, secret_name=None, secret_tags=None)]
        describe_credential_secrets(Sess(), "us-east-1", refs)
    finally:
        sc.client = orig
    assert len(calls) == 1 and refs[1]["secret_name"] == "app/payment-service-user-credentials"


def test_discovery_role_can_describe_but_never_read_secrets():
    t = open(os.path.join(ROOT, "customer-templates", "discovery-role.yaml")).read()
    assert "secretsmanager:DescribeSecret" in t
    deny = t[t.index("Sid: NeverReadSecrets"):]
    assert "secretsmanager:GetSecretValue" in deny[:400]


# ---------------------------------------------------------------- fallback policy scoped from the user's policies
USER_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": "arn:aws:s3:::reports"},
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::reports/out/*"},
    {"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"},
    {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"},
]}
ACTIONS = [{"service": "s3.amazonaws.com", "action": "ListObjectsV2", "count": 4},
           {"service": "s3.amazonaws.com", "action": "PutObject", "count": 9},
           {"service": "dynamodb.amazonaws.com", "action": "GetItem", "count": 2}]


def test_observed_actions_get_the_users_resources_not_star():
    doc, rep = scope_to_existing_access(observed_actions_policy(ACTIONS), USER_POLICY)
    by_action = {a: s for s in doc["Statement"] if s["Effect"] == "Allow" for a in s["Action"]}
    assert by_action["s3:ListBucket"]["Resource"] == "arn:aws:s3:::reports"
    assert by_action["s3:PutObject"]["Resource"] == "arn:aws:s3:::reports/out/*"
    assert by_action["dynamodb:GetItem"]["Resource"] == "*"  # the user has no statement for it
    assert rep["scoped"] == ["s3:ListBucket", "s3:PutObject"] and rep["unscoped"] == ["dynamodb:GetItem"]
    assert "dynamodb:GetItem" in describe_scoping(rep)


def test_users_deny_statements_that_apply_are_copied_and_conditions_kept():
    pol = {"Statement": USER_POLICY["Statement"] + [
        {"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::logs/*",
         "Condition": {"Bool": {"aws:SecureTransport": "true"}}}]}
    doc, rep = scope_to_existing_access(observed_actions_policy(ACTIONS), pol)
    put = [s for s in doc["Statement"] if s["Effect"] == "Allow" and "s3:PutObject" in s["Action"]]
    assert {json.dumps(s.get("Condition"), sort_keys=True) for s in put} >= {"null", json.dumps({"Bool": {"aws:SecureTransport": "true"}}, sort_keys=True)}
    assert any(s["Effect"] == "Deny" and s["Action"] == "s3:DeleteObject" for s in doc["Statement"]) is False
    doc2, rep2 = scope_to_existing_access(
        {"Statement": [{"Sid": "ObservedS3", "Effect": "Allow", "Action": ["s3:DeleteObject"], "Resource": "*"}]},
        {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::reports/*"},
                       {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"}]})
    assert rep2["denies_copied"] == 1 and doc2["Statement"][-1]["Effect"] == "Deny"


def test_an_action_the_user_has_on_star_keeps_star_and_reviewed_statements_are_untouched():
    doc, rep = scope_to_existing_access(
        {"Statement": [{"Sid": "ObservedSts", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
                       {"Sid": "OwnerScoped", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}]}, USER_POLICY)
    assert doc["Statement"][0]["Resource"] == "*" and rep["unscoped"] == []
    assert doc["Statement"][1] == {"Sid": "OwnerScoped", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}


def test_planner_fallback_uses_scoped_policy(monkeypatch):
    """The sandbox case: policy generation returned nothing, so the draft used to be Resource "*" and failed NNA."""
    seen = {}

    class Store:
        @staticmethod
        def key_bundle(t, k):
            u = usage()
            u["windows"]["180"]["actions"] = ACTIONS[:2]
            return {"profile": profile(), "usage": u, "recommendation": None}

        @staticmethod
        def get(t, pk, sk):
            return {"policies": []}

        @staticmethod
        def put(t, pk, sk, item, gsi=None):
            seen["plan"] = item

    monkeypatch.setattr(planner, "store", Store)
    monkeypatch.setattr(planner, "discovery_session", lambda *a, **k: None)
    monkeypatch.setattr(planner, "client", lambda *a, **k: None)
    monkeypatch.setattr(planner, "existing_user_policy", lambda iam, name, prof: USER_POLICY)
    monkeypatch.setattr(planner, "validate_policy", lambda aa, doc: [])

    def nna(aa, doc, existing):
        seen["doc"] = doc
        return "PASS"
    monkeypatch.setattr(planner, "check_no_new_access", nna)
    monkeypatch.setattr(planner, "workload_detail", lambda sess, target: {})
    monkeypatch.setattr(planner, "workload_boundary", lambda sess, name: None)
    monkeypatch.setattr(planner.audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(planner, "assemble_plan", lambda *a, **k: {"plan_id": "p1", "status": "PLANNED", "gates": [], "pattern": "ECS_TASK_ROLE",
                                                                    "created_at": "2026-11-20T00:00:00Z",
                                                                    "passrole": {"calls": []}, "policy_source": a[5]})

    class S:
        table_name = audit_table_name = "t"
        home_region = "us-east-1"
        remediation_role_name = "AccessKeyMigrationRemediationRole"
        partition, observation_window_days, allowed_patterns = "aws", 14, ("LAMBDA", "ECS")
    planner.assemble({"plan_id": "p1", "key_id": "AKIAEXAMPLE", "target": None, "generation": {"days": 1}}, S())
    resources = {s["Resource"] for s in seen["doc"]["Statement"] if s["Effect"] == "Allow"}
    assert "*" not in resources
    assert seen["plan"]["policy_scoping"]["scoped"] == ["s3:ListBucket", "s3:PutObject"]
    assert "copied from the user's current policies" in seen["plan"]["policy_source"]
    assert "no calls in the window" in seen["plan"]["policy_source"]


def test_version_and_changelog_name_0130():
    version = tuple(int(x) for x in open(os.path.join(ROOT, "VERSION")).read().strip().split("."))
    assert version >= (0, 1, 30)
    assert "## " + ".".join(map(str, version)) + " - " in open(os.path.join(ROOT, "docs", "CHANGELOG.md")).read()
