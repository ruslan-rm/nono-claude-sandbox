#!/usr/bin/env python3
"""Generate a nono profile that gives Claude Code READ-ONLY AWS access through nono's SigV4 proxy.

Runs on the HOST. The sandboxed agent only gets placeholder keys; the nono proxy re-signs every
request on the host with the given AWS (SSO) profile, after checking it against endpoint_policy.

usage: gen-claude-aws-profile.py <aws-profile> <region> <out-file> [nono-profile-name]

To allow more:
  - new service    -> add to `routes`: query_json_route("<svc>") for Query/JSON APIs
                      (dynamodb, sqs, sns, ecr, eks, ssm, ...) or rest_get_only(...) for REST APIs
  - new operation  -> add a glob to READ_OPS (or remove it from DENY_OPS)
then delete the generated profile and relaunch (cs-aws / cs-ops regenerate it).
"""
import json, sys

AWS_PROFILE = sys.argv[1]
REGION = sys.argv[2]
out = sys.argv[3]
NAME = sys.argv[4] if len(sys.argv) > 4 else "claude-aws"

# operations that return credentials/secrets or execute code: always denied
DENY_OPS = ["AssumeRole*", "GetSessionToken", "GetFederationToken", "GetAuthorizationToken",
            "GetPasswordData", "GetSecretValue", "GetParameter*", "Decrypt", "GenerateDataKey*",
            "GetRoleCredentials", "GetFunction*", "Invoke*", "GetLaunchTemplateData",
            "Unknown"]
READ_OPS = ["Describe*", "List*", "Get*", "FilterLogEvents", "Lookup*", "Search*"]


def query_json_route(service, extra_allow=None, read_ops=READ_OPS):
    allow = [{"method": "POST", "path": "/", "operations": read_ops},
             {"method": "GET", "path": "/", "operations": read_ops}]
    if extra_allow:
        allow += extra_allow
    return {
        "upstream": f"https://{service}.*.amazonaws.com",
        "aws_auth": {"profile": AWS_PROFILE, "service": service},
        "endpoint_policy": {
            "default": {"decision": "deny"},
            "deny": [{"method": "*", "path": "/**", "operations": DENY_OPS,
                      "reason": "returns credentials/secrets or executes code"}],
            "allow": allow,
        },
    }


def rest_get_only(upstream, service):
    return {
        "upstream": upstream,
        "aws_auth": {"profile": AWS_PROFILE, "service": service},
        "endpoint_policy": {"default": {"decision": "deny"},
                            "allow": [{"method": "GET", "path": "/**"},
                                      {"method": "HEAD", "path": "/**"}]},
    }


routes = {
    "aws-sts": {
        "upstream": "https://sts.*.amazonaws.com",
        "aws_auth": {"profile": AWS_PROFILE, "service": "sts"},
        "endpoint_policy": {"default": {"decision": "deny"},
                            "allow": [{"method": "POST", "path": "/", "operations": ["GetCallerIdentity"]}]},
    },
    "aws-ec2": query_json_route("ec2"),
    "aws-ecs": query_json_route("ecs"),
    "aws-logs": query_json_route("logs"),
    "aws-cloudformation": query_json_route("cloudformation"),
    "aws-rds": query_json_route("rds"),
    "aws-monitoring": query_json_route("monitoring"),
    "aws-elb": query_json_route("elasticloadbalancing"),
    "aws-lambda": rest_get_only("https://lambda.*.amazonaws.com", "lambda"),
    "aws-s3": rest_get_only("https://s3.*.amazonaws.com", "s3"),
}
# lambda: GetFunction (/functions/<name>) returns env vars and a presigned code URL -> list only
routes["aws-lambda"]["endpoint_policy"] = {"default": {"decision": "deny"},
                                           "allow": [{"method": "GET", "path": "/*/functions"},
                                                     {"method": "GET", "path": "/*/functions/"}]}

profile = {
    "meta": {"name": NAME, "version": "1.0.0",
             "description": f"claude-safe + read-only AWS via nono SigV4 proxy (signs as '{AWS_PROFILE}' on the host)"},
    "extends": "claude-safe",
    "network": {"credentials": list(routes), "custom_credentials": routes},
    "environment": {"set_vars": {
        "AWS_ACCESS_KEY_ID": "NONOPLACEHOLDER0001",
        "AWS_SECRET_ACCESS_KEY": "nono-placeholder",
        "AWS_REGION": REGION,
        "AWS_DEFAULT_REGION": REGION,
        "AWS_CONFIG_FILE": "/dev/null",
        "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
        "AWS_PAGER": "",
        "SBX_NONO_PROFILE": NAME,
        "SBX_NONO_AWS_MODE": "proxy",
        "SBX_NONO_AWS_PROFILE": AWS_PROFILE}},
}
json.dump(profile, open(out, "w"), indent=2, ensure_ascii=False)
print("written", out, "routes:", len(routes))
