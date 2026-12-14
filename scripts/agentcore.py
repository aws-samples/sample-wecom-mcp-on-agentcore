#!/usr/bin/env python3
"""
Create / update lifecycle of the AgentCore Runtime and its endpoint.

Why not CDK: at the time, AgentCore Runtime had no mature CFN/CDK construct, and the flow
"create → update on conflict → version increments → endpoint moves to the new version" is
imperative. It lives in a standalone script so it can be rerun and debugged on its own.

Design choices:
  1. Catch client.exceptions.ConflictException instead of matching the string `'Conflict' in str(e)`
  2. Look up the runtime by name first and then decide create/update, instead of using exceptions for control flow
  3. --dry-run only prints the configuration that would be submitted

Usage:
  python3 agentcore.py --name wecom_mcp --role-arn arn:... --image-uri ...:tag \\
      --region us-east-1 --authorize-base https://xxx.cloudfront.net [--dry-run]

On success, prints one line of JSON to stdout: {"runtimeId":..., "runtimeArn":..., "version":..., "endpoint":"ep"}
"""
import argparse
import json
import sys
import time

# boto3 is deliberately **not imported at module top level**: --help and --dry-run should not
# become unusable just because boto3 is not installed.
# (The first version imported it at the top, and on machines without boto3 even the help text
# could not be shown.)


def _boto3():
    try:
        import boto3                      # noqa: PLC0415
    except ImportError:
        sys.exit('Missing boto3: pip install -r scripts/requirements.txt')
    return boto3

ENDPOINT_NAME = 'ep'
READY_TIMEOUT_S = 300
POLL_INTERVAL_S = 5

# Identity injection channel. **If this header is missing from the allowlist, the container never
# receives an identity and no error is reported anywhere**: AgentCore silently drops custom
# headers that are not on the allowlist.
# WeCom only needs the userId. The container fetches the credentials itself from Secrets Manager
# (docker/lib/credentials.js).
REQUEST_HEADER_ALLOWLIST = ['X-Runtime-User-Id']


def build_config(a):
    return {
        'roleArn': a.role_arn,
        'agentRuntimeArtifact': {'containerConfiguration': {'containerUri': a.image_uri}},
        'networkConfiguration': {'networkMode': 'PUBLIC'},
        'protocolConfiguration': {'serverProtocol': 'MCP'},
        'lifecycleConfiguration': {'idleRuntimeSessionTimeout': a.idle_timeout},
        'requestHeaderConfiguration': {'requestHeaderAllowlist': REQUEST_HEADER_ALLOWLIST},
        'environmentVariables': {
            'AWS_REGION': a.region,
            'AUTHORIZE_BASE': a.authorize_base,
            'SECRET_PREFIX': a.secret_prefix,
            'USER_SECRET_KMS_KEY_ARN': a.kms_key_arn,
            'WECOM_SECRETS_PROVIDER': 'aws',
            'WECOM_TMP_ROOT': '/tmp/wc',
            'WECOM_SCHEMA_DIR': '/app/schemas',
            # 'true' hides every send / create / change / delete method (docker/lib/read-only.js)
            'WECOM_READ_ONLY': 'true' if a.read_only else 'false',
        },
    }


def find_by_name(c, name):
    """Page through runtimes looking for one with this name. Does not use exceptions for control flow."""
    token = None
    while True:
        kw = {'nextToken': token} if token else {}
        page = c.list_agent_runtimes(**kw)
        for r in page.get('agentRuntimes', []):
            if r.get('agentRuntimeName') == name:
                return r['agentRuntimeId']
        token = page.get('nextToken')
        if not token:
            return None


def wait_ready(get, describe_kw, label):
    deadline = time.time() + READY_TIMEOUT_S
    last = None
    while time.time() < deadline:
        r = get(**describe_kw)
        s = r.get('status')
        if s != last:
            print(f'  {label}: {s}', file=sys.stderr)
            last = s
        if s == 'READY':
            return r
        if s and ('FAILED' in s):
            reason = r.get('failureReason') or r.get('statusReason') or 'no reason given'
            sys.exit(f'  {label} failed: {s}: {reason}')
        time.sleep(POLL_INTERVAL_S)
    sys.exit(f'  {label} not ready within {READY_TIMEOUT_S}s (last status {last})')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--name', required=True, help='agentRuntimeName (letters, digits and underscores only)')
    p.add_argument('--role-arn', required=True)
    p.add_argument('--image-uri', required=True)
    p.add_argument('--region', required=True)
    p.add_argument('--authorize-base', required=True, help='CloudFront endpoint; the container uses it to build the authorization link')
    p.add_argument('--secret-prefix', default='wecom-mcp-on-agentcore/users')
    p.add_argument('--kms-key-arn', default='')
    p.add_argument('--idle-timeout', type=int, default=1800,
                   help='Idle session timeout in seconds. QR code polling lasts up to 300s, so leave ample margin')
    p.add_argument('--app-tag', default='default')
    p.add_argument('--read-only', action='store_true',
                   help='expose only read methods (no sending, creating, changing or deleting)')
    p.add_argument('--dry-run', action='store_true')
    a = p.parse_args()

    cfg = build_config(a)
    if a.dry_run:
        print(json.dumps({'agentRuntimeName': a.name, **cfg}, ensure_ascii=False, indent=2))
        return

    boto3 = _boto3()
    c = boto3.client('bedrock-agentcore-control', region_name=a.region)

    rid = find_by_name(c, a.name)
    if rid:
        print(f'  {a.name} already exists ({rid}), updating', file=sys.stderr)
        # update_agent_runtime does not accept tags; tags set at create time are kept
        c.update_agent_runtime(agentRuntimeId=rid, **cfg)
    else:
        print(f'  Creating {a.name}', file=sys.stderr)
        try:
            resp = c.create_agent_runtime(
                agentRuntimeName=a.name,
                description='WeCom MCP Server (wecom-cli)',
                tags={'project': 'wecom-mcp-on-agentcore', 'app': a.app_tag},
                **cfg,
            )
            rid = resp['agentRuntimeId']
        except c.exceptions.ConflictException:
            # Collided with another deployment: look it up again, then update
            rid = find_by_name(c, a.name)
            if not rid:
                sys.exit('  ConflictException, but no runtime with this name was found. Check manually')
            c.update_agent_runtime(agentRuntimeId=rid, **cfg)

    rt = wait_ready(c.get_agent_runtime, {'agentRuntimeId': rid}, 'runtime')
    version = str(rt.get('agentRuntimeVersion', '1'))

    # The endpoint must follow the runtime's current version: update increments the version,
    # and if the endpoint still points to the old version, traffic never reaches the new image.
    # Note that the API's parameter names are inconsistent: create uses name=, update uses endpointName=
    try:
        c.create_agent_runtime_endpoint(
            agentRuntimeId=rid, name=ENDPOINT_NAME, agentRuntimeVersion=version)
        print(f'  Created endpoint {ENDPOINT_NAME} → v{version}', file=sys.stderr)
    except c.exceptions.ConflictException:
        c.update_agent_runtime_endpoint(
            agentRuntimeId=rid, endpointName=ENDPOINT_NAME, agentRuntimeVersion=version)
        print(f'  Updated endpoint {ENDPOINT_NAME} → v{version}', file=sys.stderr)

    wait_ready(c.get_agent_runtime_endpoint,
               {'agentRuntimeId': rid, 'endpointName': ENDPOINT_NAME}, 'endpoint')

    account = boto3.client('sts', region_name=a.region).get_caller_identity()['Account']
    arn = f'arn:aws:bedrock-agentcore:{a.region}:{account}:runtime/{rid}'
    print(json.dumps({
        'runtimeId': rid, 'runtimeArn': arn, 'version': version, 'endpoint': ENDPOINT_NAME,
    }, ensure_ascii=False))


if __name__ == '__main__':
    main()
