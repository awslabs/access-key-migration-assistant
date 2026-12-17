# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The REST API must use an enhanced TLS security policy, not API Gateway's legacy default.

Without a security policy, API Gateway accepts TLS 1.0 and 1.1 and offers RSA key exchange on the API endpoint.
The stack sets the policy on the underlying AWS::ApiGateway::RestApi resource. These tests read the stack as text,
so they run without Node.js.
"""
import os
import re

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")

with open(os.path.join(ROOT, "infra", "lib", "api-stack.ts")) as f:
    STACK = f.read()


def _const(name):
    m = re.search(r"export const %s = '([^']+)';" % name, STACK)
    assert m, "%s is not defined in api-stack.ts" % name
    return m.group(1)


def test_the_api_uses_an_enhanced_tls_13_security_policy():
    policy = _const("API_SECURITY_POLICY")
    # Enhanced policies start with SecurityPolicy_; the legacy ones (TLS_1_0, TLS_1_2) do not.
    assert policy.startswith("SecurityPolicy_TLS13_"), policy
    assert "_PQ_" in policy, "the policy should offer post-quantum key exchange: " + policy


def test_an_enhanced_policy_comes_with_an_endpoint_access_mode():
    assert _const("API_ENDPOINT_ACCESS_MODE") in ("BASIC", "STRICT")


def test_both_properties_are_set_on_the_rest_api_resource():
    assert "api.node.defaultChild as apigw.CfnRestApi" in STACK
    assert "addPropertyOverride('SecurityPolicy', API_SECURITY_POLICY)" in STACK
    assert "addPropertyOverride('EndpointAccessMode', API_ENDPOINT_ACCESS_MODE)" in STACK
