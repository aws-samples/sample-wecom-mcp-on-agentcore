#!/usr/bin/env bash
# Build and push the container image on CodeBuild (ARM).
#
# Why it exists: AgentCore Runtime only runs ARM64, and docker build on an x86 machine fails with
# `exec /bin/sh: exec format error`. This path means the person deploying **needs no local
# container runtime at all**, so Windows and Intel Macs can deploy too.
#
# Usage (normally called by deploy.sh, but it can also run on its own):
#   bash scripts/build-remote.sh <bucket> <project> <image-uri> [region] [profile-args...]
set -euo pipefail

BUCKET="$1"; PROJECT="$2"; IMAGE_URI="$3"; REGION="${4:-us-east-1}"
shift 4 || true
AWSBIN="${AWS:-aws}"
aws_() { "$AWSBIN" --region "$REGION" "$@"; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

ZIP="$(mktemp -d)/source.zip"

# Package only the files the Dockerfile copies, never the whole working tree: the tree can hold
# local state such as .deploy-outputs.json (account ID), local notes, or a token file written by
# mint-token.js, and none of that should be uploaded to S3.
echo "① Package source"
zip -qr "$ZIP" docker/Dockerfile docker/package.json docker/package-lock.json \
  docker/server.js docker/lib tools schemas/tier1.txt \
  -x '*/node_modules/*' '*/__pycache__/*' '*.pyc'
echo "   $(du -h "$ZIP" | cut -f1)"

echo "② Upload to s3://${BUCKET}/source.zip"
aws_ s3 cp "$ZIP" "s3://${BUCKET}/source.zip" --only-show-errors
rm -rf "$(dirname "$ZIP")"

echo "③ Start CodeBuild"
BUILD_ID=$(aws_ codebuild start-build \
  --project-name "$PROJECT" \
  --environment-variables-override "name=IMAGE_URI,value=${IMAGE_URI},type=PLAINTEXT" \
  --query 'build.id' --output text)
echo "   $BUILD_ID"

echo "④ Wait for the build to finish (an ARM build takes about 3-6 minutes)"
while true; do
  sleep 15
  read -r PHASE STATUS <<<"$(aws_ codebuild batch-get-builds --ids "$BUILD_ID" \
    --query 'builds[0].[currentPhase,buildStatus]' --output text)"
  printf '   %s / %s\n' "$PHASE" "$STATUS"
  [ "$STATUS" = "IN_PROGRESS" ] || break
done

if [ "$STATUS" != "SUCCEEDED" ]; then
  echo "   ✗ Build failed ($STATUS). Logs:"
  # Print the log location directly so there is no need to dig through the console
  aws_ codebuild batch-get-builds --ids "$BUILD_ID" \
    --query 'builds[0].logs.[groupName,streamName]' --output text | sed 's/^/     /'
  echo "   View: $AWSBIN logs tail <groupName> --log-stream-names <streamName> --region $REGION"
  exit 1
fi

echo "   ✓ Build succeeded"
