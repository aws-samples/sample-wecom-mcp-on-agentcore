#!/usr/bin/env bash
#
# Remote MCP server for WeCom: deployment orchestration.
#
# The order matters. Several dependencies cannot be reversed:
#   ① Preflight checks (ARM64 is a hard requirement)
#   ② SSM signing root key (not created by CDK: recreating the stack would replace the key
#      and invalidate every MCP token already issued)
#   ③ CDK deploy → yields the CloudFront endpoint, KMS ARN and Lambda names
#   ④ Build the image and push it to ECR (needs the account info from ③, but not the stack outputs)
#   ⑤ AgentCore Runtime (needs AUTHORIZE_BASE from ③ and the image from ④)
#   ⑥ Write back the Lambda environment variables (needs RUNTIME_ARN from ⑤)
#
# Usage:
#   ./scripts/deploy.sh [--app <slug>] [--region <region>] [--profile <p>] \
#                       [--skip-image] [--redirect-hosts a.com,b.com] [--read-only]
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)

SLUG=""; REGION="${AWS_REGION:-us-east-1}"; SKIP_IMAGE=0; PROFILE_ARG=()
# local = build on this machine with docker/finch (requires an arm64 host)
# codebuild = remote ARM build (no container runtime needed on this machine)
# auto = detect: local if a working container runtime is present and the host is arm64, otherwise codebuild
BUILD_MODE="${WECOM_BUILD_MODE:-auto}"
# Left empty here. The default is computed **after** argument parsing because it depends on
# REGION, and REGION may be overridden by --region.
REDIRECT_HOSTS="${WECOM_REDIRECT_HOSTS:-}"
# --read-only (or WECOM_READ_ONLY=1|true|yes): the runtime exposes only read methods, so an agent
# cannot be talked into sending messages or mail, or changing documents, by text it has read.
# The mode is applied on every run: a later run without the flag switches read-only OFF again.
case "$(printf '%s' "${WECOM_READ_ONLY:-}" | tr '[:upper:]' '[:lower:]')" in
  1|true|yes) READ_ONLY=1 ;;
  ""|0|false|no) READ_ONLY=0 ;;
  *) echo "Invalid WECOM_READ_ONLY=${WECOM_READ_ONLY} (use 1/true/yes or 0/false/no)"; exit 1 ;;
esac
while [ $# -gt 0 ]; do
  case "$1" in
    --app) SLUG="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --profile) PROFILE_ARG=(--profile "$2"); export AWS_PROFILE="$2"; shift 2 ;;
    --skip-image) SKIP_IMAGE=1; shift ;;
    --build) BUILD_MODE="$2"; shift 2 ;;
    --redirect-hosts) REDIRECT_HOSTS="$2"; shift 2 ;;
    --read-only) READ_ONLY=1; shift ;;
    *) echo "Unknown argument $1"; exit 1 ;;
  esac
done
# CDK, boto3 (agentcore.py) and build-remote.sh all read the Region from the environment.
export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"

# The Quick cloud callback URL is https://{region}.quicksight.aws.amazon.com/sn/oauthcallback
# (official docs: quick/latest/userguide/zapier-integration.html → Configuring Zapier;
#  the same format appears on the Adobe / Shopify / Figma / Moody's integration pages).
# **The region prefix is required**: redirectAllowed() compares hosts exactly, so listing only
# the bare domain gets rejected as invalid_redirect_uri. The bare domain is kept as well; it costs
# nothing and covers variants.
# Quick Desktop uses loopback, which the code always allows, so it does not need to be listed here.
# Access token lifetime on the OAuth path (minutes). Default is 30 days.
# It must be passed explicitly: the environment variables are **replaced as a whole set**, so if it
# is not listed here the next deployment falls back to the default in the code.
# The reason for 30 days is in the ACCESS_TTL_MS comment in lambda/oauth/index.js:
# Quick renews reactively (measured: it refreshed 4.2 minutes after expiry). That failure window
# occurs once per lifetime period, so a shorter period means more frequent user-visible failures.
ACCESS_TTL_MIN="${WECOM_ACCESS_TTL_MINUTES:-43200}"

: "${REDIRECT_HOSTS:=${REGION}.quicksight.aws.amazon.com,quicksight.aws.amazon.com}"

SFX=""; [ -n "$SLUG" ] && SFX="-$SLUG"
STACK="WecomMcpOnAgentCore${SFX}"
PREFIX="wecom-mcp-on-agentcore"; [ -n "$SLUG" ] && PREFIX="$PREFIX/$SLUG"
STATE_PARAM="/${PREFIX}/state-secret"
# agentRuntimeName only accepts letters, digits and underscores, so hyphens are converted
# Keep in sync with runtimeName in infra/lib/wecom-mcp-stack.ts (IAM is scoped to this name prefix).
RUNTIME_NAME="wecom_mcp_on_agentcore$(echo "$SFX" | tr '-' '_')"
ECR_REPO="wecom-mcp${SFX}"
IMAGE_TAG="$(git rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M%S)"
# Add a suffix when the working tree has uncommitted changes. Otherwise the new image would
# overwrite the tag that belongs to HEAD, the Runtime might not notice the image changed, and
# there would be no way to trace which version is running.
if [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
  IMAGE_TAG="${IMAGE_TAG}-dirty-$(date +%Y%m%d%H%M%S)"
fi

AWS="${AWS:-aws}"          # shells spawned by launchd often lack /usr/local/bin
DOCKER="${DOCKER:-docker}" # finch / podman / nerdctl can be substituted
PY_BIN="${PY_BIN:-python3}" # needs boto3; the system python is often blocked as externally-managed,
                           # so use python3 -m venv .venv && .venv/bin/pip install -r scripts/requirements.txt
aws_() { "$AWS" "$@" --region "$REGION" "${PROFILE_ARG[@]+"${PROFILE_ARG[@]}"}"; }
say() { printf '\n\033[1;36m▸ %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m  ! %s\033[0m\n' "$*"; }

# ---------- ① Preflight checks ----------
say "① Preflight checks"

ARCH=$(uname -m)
# Linux on Graviton reports aarch64, macOS on Apple Silicon reports arm64. Both can build the
# ARM64 image locally; any other architecture builds it with CodeBuild (ARM).
IS_ARM=0; { [ "$ARCH" = "arm64" ] || [ "$ARCH" = "aarch64" ]; } && IS_ARM=1

for c in "$AWS" "$PY_BIN" node npm; do
  command -v "$c" >/dev/null || { echo "  ✗ Missing $c"; exit 1; }
done
"$PY_BIN" -c 'import boto3' 2>/dev/null \
  || { echo "  ✗ $PY_BIN is missing boto3. Suggested fix: python3 -m venv .venv && .venv/bin/pip install -r scripts/requirements.txt, then PY_BIN=.venv/bin/python"; exit 1; }

# Choose the build mode. **A container runtime is no longer a hard dependency**: without one the
# build goes to CodeBuild (ARM), so machines running Windows, Intel Macs, or machines without
# Docker can still deploy.
# AgentCore only runs ARM64, so a local build also requires the host itself to be arm64. A local
# build on x86 fails with `exec /bin/sh: exec format error`, so that case always goes to CodeBuild.
if [ "$SKIP_IMAGE" -eq 1 ]; then
  BUILD_MODE=skip
elif [ "$BUILD_MODE" = "auto" ]; then
  if command -v "$DOCKER" >/dev/null 2>&1 \
     && "$DOCKER" info >/dev/null 2>&1 \
     && [ "$IS_ARM" -eq 1 ]; then
    BUILD_MODE=local
  else
    BUILD_MODE=codebuild
  fi
fi
if [ "$BUILD_MODE" = "local" ]; then
  command -v "$DOCKER" >/dev/null || { echo "  ✗ --build local was given but $DOCKER was not found"; exit 1; }
  "$DOCKER" info >/dev/null 2>&1 || { echo "  ✗ The container daemon is not running ($DOCKER)"; exit 1; }
  [ "$IS_ARM" -eq 1 ] || { echo "  ✗ --build local requires an arm64 host (current: $ARCH); use --build codebuild instead"; exit 1; }
fi

ACCOUNT_ID=$(aws_ sts get-caller-identity --query Account --output text)
echo "  Account $ACCOUNT_ID / Region $REGION / Arch $ARCH"
echo "  Image tag $IMAGE_TAG / Build mode $BUILD_MODE"
if [ "$READ_ONLY" = 1 ]; then
  echo "  Read-only mode: on (only read methods are exposed)"
else
  echo "  Read-only mode: off (pass --read-only on every run to keep it on)"
fi

# ---------- ② SSM signing root key ----------
say "② Signing root key"
# Deliberately not created by CDK: recreating the stack would replace the root key, which
# immediately invalidates every MCP token already issued and signs out all users. So the script
# creates it, and **only when it does not exist yet**.
# The value is a keyring JSON (see lambda/shared/token-format.js). To rotate, use
# scripts/rotate-signing-key.js. Do not overwrite this parameter by hand.
if aws_ ssm get-parameter --name "$STATE_PARAM" --with-decryption >/dev/null 2>&1; then
  echo "  Already exists, left unchanged (use scripts/rotate-signing-key.js to rotate)"
else
  aws_ ssm put-parameter --name "$STATE_PARAM" --type SecureString \
    --value "$(python3 -c 'import json,secrets;print(json.dumps({"active":"1","keys":{"1":secrets.token_urlsafe(48)}}))')" >/dev/null
  echo "  Created $STATE_PARAM"
fi

# ---------- ③ CDK ----------
say "③ CDK deploy"
# The Lambda dependencies must be installed into lambda/node_modules first: @smithy/* and
# @aws-crypto/* are not guaranteed to ship with the Node.js Lambda runtime, so the asset must be
# self-contained.
( cd lambda && npm install --omit=dev --no-fund --no-audit >/dev/null )
( cd infra && npm install --no-fund --no-audit >/dev/null && npx tsc --noEmit )
( cd infra && npx cdk deploy "$STACK" -c "slug=$SLUG" --require-approval never \
    --outputs-file "$ROOT/.deploy-outputs.json" )

out() { python3 -c "
import json,sys
d=json.load(open('$ROOT/.deploy-outputs.json'))
print(list(d.values())[0].get('$1',''))"; }

ENDPOINT=$(out Endpoint)
KMS_ARN=$(out UserSecretKmsKeyArn)
SECRET_PREFIX=$(out SecretPrefix)
OAUTH_FN=$(out OAuthFunctionName)
MW_FN=$(out MiddlewareFunctionName)
[ -n "$ENDPOINT" ] || { echo "  ✗ Could not read the CloudFront endpoint"; exit 1; }
echo "  Endpoint $ENDPOINT"

# ---------- ④ Image ----------
if [ "$BUILD_MODE" != "skip" ]; then
  # ⚠️ Delimit variable names with ${}: when a variable is immediately followed by a multibyte
  # character (for example a full-width parenthesis), bash treats those bytes as part of the
  # variable name, and under set -u it fails with `BUILD_MODE : unbound variable` (hit in practice).
  say "④ Build and push image (${BUILD_MODE})"
  aws_ ecr describe-repositories --repository-names "$ECR_REPO" >/dev/null 2>&1 \
    || aws_ ecr create-repository --repository-name "$ECR_REPO" \
         --image-scanning-configuration scanOnPush=true >/dev/null
  REG="${ACCOUNT_ID}.dkr.ecr.${REGION}.amazonaws.com"
  IMAGE_URI="${REG}/${ECR_REPO}:${IMAGE_TAG}"
fi

if [ "$BUILD_MODE" = "local" ]; then
  # Use a **temporary** DOCKER_CONFIG instead of the default credential store.
  # Observed with finch configured with creds_helpers: osxkeychain: login returns Login Succeeded,
  # but the push right after it still fails with "no basic auth credentials". The credentials go
  # into the keychain and the push path cannot read them back. The temporary directory has no
  # credsStore, so the credentials are written there in plain text (the ECR token is valid for
  # 12 hours) and the directory is deleted as soon as the push finishes.
  TMPCFG=$(mktemp -d); chmod 700 "$TMPCFG"
  printf '{"auths":{}}' > "$TMPCFG/config.json"; chmod 600 "$TMPCFG/config.json"
  export DOCKER_CONFIG="$TMPCFG"
  cleanup_cfg() { [ -n "${TMPCFG:-}" ] && rm -rf "$TMPCFG"; unset DOCKER_CONFIG; }
  trap cleanup_cfg EXIT
  aws_ ecr get-login-password | "$DOCKER" login --username AWS --password-stdin "$REG" >/dev/null
  # The build context is the project root: the Dockerfile needs both the tools/ and docker/ subtrees
  "$DOCKER" build --platform linux/arm64 -f docker/Dockerfile -t "$IMAGE_URI" .
  "$DOCKER" push "$IMAGE_URI"
  cleanup_cfg; trap - EXIT
  echo "$IMAGE_URI" > .last-image
elif [ "$BUILD_MODE" = "codebuild" ]; then
  # Remote ARM build: no container runtime needed on this machine. The bucket and project names
  # come from the CDK outputs.
  BUILD_BUCKET=$(out BuildSourceBucket)
  BUILD_PROJECT=$(out ImageBuildProject)
  [ -n "$BUILD_BUCKET" ] && [ -n "$BUILD_PROJECT" ] \
    || { echo "  ✗ CodeBuild outputs not found. Is the CDK stack up to date?"; exit 1; }
  AWS="$AWS" bash "$(dirname "$0")/build-remote.sh" \
    "$BUILD_BUCKET" "$BUILD_PROJECT" "$IMAGE_URI" "$REGION"
  echo "$IMAGE_URI" > .last-image
else
  IMAGE_URI=$(cat .last-image 2>/dev/null || true)
  [ -n "$IMAGE_URI" ] || { echo "  ✗ --skip-image was given but there is no .last-image"; exit 1; }
  warn "Skipping image build, reusing $IMAGE_URI"
fi

# ---------- ⑤ AgentCore Runtime ----------
say "⑤ AgentCore Runtime"
# The execution role is not created by CDK (the Runtime itself is not in CDK either), so make sure it exists here
ROLE_NAME="${RUNTIME_NAME}_role"
POLDIR=$(mktemp -d); trap 'rm -rf "$POLDIR"' EXIT

# Trust policy: **the Condition is required**.
# A policy with only Principal.Service is rejected by CreateAgentRuntime:
#   ValidationException: Role validation failed ... verify that the role exists and
#   its trust policy allows assumption by this service
# The official docs require both aws:SourceAccount and aws:SourceArn conditions
# (bedrock-agentcore/latest/devguide/runtime-permissions.html → AgentCore Runtime trust policy)
cat > "$POLDIR/trust.json" <<EOF
{"Version":"2012-10-17","Statement":[{
  "Sid":"AssumeRolePolicy","Effect":"Allow",
  "Principal":{"Service":"bedrock-agentcore.amazonaws.com"},
  "Action":"sts:AssumeRole",
  "Condition":{
    "StringEquals":{"aws:SourceAccount":"${ACCOUNT_ID}"},
    "ArnLike":{"aws:SourceArn":"arn:aws:bedrock-agentcore:${REGION}:${ACCOUNT_ID}:*"}}}]}
EOF

# Permission policy = the minimum runtime set required by the official docs + this project's own
# credential read/write.
# The official part cannot be dropped: the container pulls its own image from ECR, writes logs to
# /aws/bedrock-agentcore/runtimes/*, reports X-Ray and CloudWatch metrics, and fetches a workload
# access token.
# This project additionally needs read/write on the per-user secrets plus encrypt/decrypt with the
# CMK (credential blobs).
# bedrock:InvokeModel is not needed: the container only calls the WeCom CLI and never calls a model.
cat > "$POLDIR/perm.json" <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"ECRImageAccess","Effect":"Allow",
  "Action":["ecr:BatchGetImage","ecr:GetDownloadUrlForLayer"],
  "Resource":["arn:aws:ecr:${REGION}:${ACCOUNT_ID}:repository/${ECR_REPO}"]},
 {"Sid":"ECRTokenAccess","Effect":"Allow","Action":["ecr:GetAuthorizationToken"],"Resource":"*"},
 {"Effect":"Allow","Action":["logs:DescribeLogStreams","logs:CreateLogGroup"],
  "Resource":["arn:aws:logs:${REGION}:${ACCOUNT_ID}:log-group:/aws/bedrock-agentcore/runtimes/${RUNTIME_NAME}-*"]},
 {"Effect":"Allow","Action":["logs:PutResourcePolicy"],
  "Resource":["arn:aws:logs:${REGION}:${ACCOUNT_ID}:log-group:/aws/bedrock-agentcore/runtimes/${RUNTIME_NAME}-*"]},
 {"Effect":"Allow","Action":["logs:DescribeLogGroups"],
  "Resource":["arn:aws:logs:${REGION}:${ACCOUNT_ID}:log-group:*"]},
 {"Effect":"Allow","Action":["logs:CreateLogStream","logs:PutLogEvents"],
  "Resource":["arn:aws:logs:${REGION}:${ACCOUNT_ID}:log-group:/aws/bedrock-agentcore/runtimes/${RUNTIME_NAME}-*:log-stream:*"]},
 {"Effect":"Allow","Action":["xray:PutTraceSegments","xray:PutTelemetryRecords",
   "xray:GetSamplingRules","xray:GetSamplingTargets"],"Resource":["*"]},
 {"Effect":"Allow","Action":"cloudwatch:PutMetricData","Resource":"*",
  "Condition":{"StringEquals":{"cloudwatch:namespace":"bedrock-agentcore"}}},
 {"Sid":"GetAgentAccessToken","Effect":"Allow",
  "Action":["bedrock-agentcore:GetWorkloadAccessToken",
            "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
            "bedrock-agentcore:GetWorkloadAccessTokenForUserId"],
  "Resource":["arn:aws:bedrock-agentcore:${REGION}:${ACCOUNT_ID}:workload-identity-directory/default",
              "arn:aws:bedrock-agentcore:${REGION}:${ACCOUNT_ID}:workload-identity-directory/default/workload-identity/${RUNTIME_NAME}-*"]},
 {"Sid":"WecomCredentialBlobs","Effect":"Allow",
  "Action":["secretsmanager:GetSecretValue","secretsmanager:PutSecretValue",
            "secretsmanager:CreateSecret","secretsmanager:DeleteSecret","secretsmanager:DescribeSecret",
            "secretsmanager:TagResource"],
  "Resource":"arn:aws:secretsmanager:${REGION}:${ACCOUNT_ID}:secret:${SECRET_PREFIX}/*"},
 {"Sid":"WecomCredentialKms","Effect":"Allow",
  "Action":["kms:Encrypt","kms:Decrypt","kms:GenerateDataKey","kms:DescribeKey"],
  "Resource":"${KMS_ARN}"}]}
EOF

if aws_ iam get-role --role-name "$ROLE_NAME" >/dev/null 2>&1; then
  # Reset the trust policy every time: early versions omitted the Condition, and a rerun must repair that
  aws_ iam update-assume-role-policy --role-name "$ROLE_NAME" \
    --policy-document "file://$POLDIR/trust.json" >/dev/null
  echo "  Execution role already exists, trust policy refreshed"
else
  aws_ iam create-role --role-name "$ROLE_NAME" \
    --assume-role-policy-document "file://$POLDIR/trust.json" >/dev/null
  echo "  Created execution role $ROLE_NAME"
fi
ROLE_ARN=$(aws_ iam get-role --role-name "$ROLE_NAME" --query Role.Arn --output text)

aws_ iam put-role-policy --role-name "$ROLE_NAME" --policy-name wecom-mcp-runtime \
  --policy-document "file://$POLDIR/perm.json" >/dev/null
echo "  Execution role policy updated"

# IAM is eventually consistent: using a role right after creating it occasionally causes a ValidationException
sleep 10

RESULT=$("$PY_BIN" scripts/agentcore.py \
  --name "$RUNTIME_NAME" --role-arn "$ROLE_ARN" --image-uri "$IMAGE_URI" \
  --region "$REGION" --authorize-base "$ENDPOINT" \
  --secret-prefix "$SECRET_PREFIX" --kms-key-arn "$KMS_ARN" \
  --app-tag "${SLUG:-default}" \
  $([ "$READ_ONLY" = 1 ] && echo --read-only))
RUNTIME_ARN=$(echo "$RESULT" | python3 -c 'import json,sys;print(json.load(sys.stdin)["runtimeArn"])')
RUNTIME_ID=$(echo "$RESULT" | python3 -c 'import json,sys;print(json.load(sys.stdin)["runtimeId"])')
echo "  $RUNTIME_ARN"

# ---------- ⑤b CRITICAL alarm filter on the container logs ----------
# This must be created here, not in CDK: the container's CRITICAL logs land in
# /aws/bedrock-agentcore/runtimes/<runtimeId>-{DEFAULT,ep}, and the runtimeId only exists after the step above.
# An early version attached the filter to the middleware log group: the deployment succeeded but
# the alarm could never fire.
#
# The filter watches these two events (both logged by the container):
#   credential_writeback_failed  the CLI refreshed the token during a call, but writing it back to Secrets Manager failed
#   auth_writeback_failed        the QR code scan succeeded, but storing the credentials failed (the user will think authorization worked)
# Both mean credentials may be lost, and reauthorizing creates a new bot and permanently loses
# write access to what the old bot created.
for SUFFIX in DEFAULT ep; do
  LG="/aws/bedrock-agentcore/runtimes/${RUNTIME_ID}-${SUFFIX}"
  # AgentCore creates these log groups on the first invocation. Create them now if needed, so
  # the filter exists from the start and the alarm cannot stay silent forever.
  if ! aws_ logs describe-log-groups --log-group-name-prefix "$LG" \
       --query 'logGroups[0].logGroupName' --output text 2>/dev/null | grep -q "$LG"; then
    aws_ logs create-log-group --log-group-name "$LG" >/dev/null 2>&1 || true
  fi
  # Container logs contain user IDs. Keep them 30 days, the same as the Lambda log groups.
  aws_ logs put-retention-policy --log-group-name "$LG" --retention-in-days 30 >/dev/null 2>&1 \
    || warn "Could not set retention on $LG"
  if aws_ logs put-metric-filter \
      --log-group-name "$LG" \
      --filter-name wecom-mcp-critical \
      --filter-pattern '{ $.level = "CRITICAL" }' \
      --metric-transformations \
        "metricName=CredentialWritebackLost,metricNamespace=WecomMcp,metricValue=1,defaultValue=0" \
      >/dev/null; then
    echo "  Alarm filter created: ${SUFFIX}"
  else
    warn "Could not create the alarm filter on $LG; rerun this script to retry"
  fi
done

# ---------- ⑥ Write back Lambda environment variables ----------
say "⑥ Write back Lambda configuration"
# ⚠️ update-function-configuration **replaces the whole environment**.
# Passing only RUNTIME_ARN would wipe every other variable CDK set, so the complete set must be
# passed again in one call.
#
# ⚠️ Use JSON instead of the `Variables={k=v,k=v}` shorthand: the shorthand **also treats commas
# inside values as key separators**. ALLOWED_REDIRECT_HOSTS is a comma-separated list of hosts, and
# with the shorthand it fails with
#   ParamValidation: Expected: '=', received: '}'
# The JSON is generated with python instead of being assembled by hand, which also leaves quote
# escaping to the json module.
env_json() {
  "${PY_BIN:-python3}" -c '
import json, sys
print(json.dumps({"Variables": dict(kv.split("=", 1) for kv in sys.argv[1:])}))
' "$@"
}

COMMON_KV=(
  "DEPLOY_REGION=${REGION}"
  "STATE_SECRET_PARAM=${STATE_PARAM}"
  "SECRET_PREFIX=${SECRET_PREFIX}"
  "USER_SECRET_KMS_KEY_ARN=${KMS_ARN}"
  "AUTHORIZE_BASE=${ENDPOINT}"
  "RUNTIME_ARN=${RUNTIME_ARN}"
)

aws_ lambda update-function-configuration --function-name "$MW_FN" \
  --environment "$(env_json "${COMMON_KV[@]}")" >/dev/null
echo "  middleware ✓"

aws_ lambda update-function-configuration --function-name "$OAUTH_FN" \
  --environment "$(env_json "${COMMON_KV[@]}" \
    "OAUTH_CODES_TABLE=wecom-mcp-oauth-codes${SFX}" \
    "AUTH_FLOWS_TABLE=wecom-mcp-auth-flows${SFX}" \
    "REFRESH_TOKENS_TABLE=wecom-mcp-refresh-tokens${SFX}" \
    "IDENTITIES_TABLE=wecom-mcp-identities${SFX}" \
    "ACCESS_TOKEN_TTL_MINUTES=${ACCESS_TTL_MIN}" \
    "ALLOWED_REDIRECT_HOSTS=${REDIRECT_HOSTS}")" >/dev/null
echo "  oauth ✓"

# ---------- Done ----------
cat <<EOF

$(printf '\033[1;32mDeployment complete\033[0m')

  MCP endpoint     ${ENDPOINT}/mcp
  Metadata         ${ENDPOINT}/.well-known/oauth-protected-resource

  Connecting clients:
    · Kiro / Claude Code / Codex: enter the MCP endpoint; DCR registers the client automatically
    · Amazon Quick: create an MCP cloud connector, keep the authentication setting at the default OAuth app, and leave the credentials empty
  Reminders:
    · Users sign in from their MCP client; the client opens the WeCom QR code page by itself
    · When reauthorizing, tell users to choose "bind existing bot" (「绑定已有机器人」). Creating a new bot loses edit access to objects created by the old bot
    · A failed credential write-back triggers a CRITICAL alarm, so make sure to subscribe to the SNS topic
EOF
