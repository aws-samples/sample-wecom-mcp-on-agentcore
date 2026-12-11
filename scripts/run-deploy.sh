#!/usr/bin/env bash
# Wrapper for running deploy.sh: it **auto-detects** the local tools and keeps the environment
# differences in one file.
#
# Why it exists:
#  1. Shells spawned by a GUI or launchd often lack /usr/local/bin, so `aws` is not on PATH; the
#     container runtime may be finch / podman / nerdctl instead of docker; boto3 is often installed
#     in a virtual environment inside the project.
#  2. The caller only needs one command and does not have to remember a series of exports.
#
# All three variables can be overridden from outside. When detection fails, the script prints a
# fix you can run:
#     AWS=/path/to/aws DOCKER=/path/to/podman PY_BIN=/path/to/python \
#       bash scripts/run-deploy.sh --region ap-northeast-1
#
# Usage: bash scripts/run-deploy.sh [arguments passed to deploy.sh...]
#   Common: --region <region>  --build auto|local|codebuild  --skip-image

set -euo pipefail
cd "$(dirname "$0")/.."

# Shells spawned by a GUI often lack these two directories; add them to PATH before detecting
PATH="/usr/local/bin:/opt/homebrew/bin:$PATH"
export PATH

# ---------- aws CLI (required) ----------
if [ -z "${AWS:-}" ]; then
  AWS="$(command -v aws || true)"
fi
if [ -z "$AWS" ]; then
  echo "✗ aws CLI not found. Install it: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"
  echo "  If it is installed but not detected, set it explicitly: AWS=/full/path/to/aws bash scripts/run-deploy.sh ..."
  exit 1
fi
export AWS

# ---------- Container runtime (optional) ----------
# Not finding one is not an error: deploy.sh falls back to a remote CodeBuild (ARM) build, so no
# container environment is needed on this machine.
if [ -z "${DOCKER:-}" ]; then
  # Two detection passes: first look for one whose **daemon actually responds**. If none responds,
  # fall back to one that exists but is not running, so that deploy.sh prints an accurate message.
  # Simply taking the first one found in PATH order can easily pick a docker that is installed but
  # not running, which wastes a run on a failure.
  for c in docker finch podman nerdctl "$HOME/.toolbox/bin/finch"; do
    if command -v "$c" >/dev/null 2>&1 && "$c" info >/dev/null 2>&1; then DOCKER="$c"; break; fi
  done
fi
if [ -z "${DOCKER:-}" ]; then
  for c in docker finch podman nerdctl "$HOME/.toolbox/bin/finch"; do
    if command -v "$c" >/dev/null 2>&1; then DOCKER="$c"; break; fi
  done
fi
export DOCKER="${DOCKER:-docker}"

# ---------- python + boto3 (required: the AgentCore Runtime is not managed by CDK) ----------
if [ -z "${PY_BIN:-}" ]; then
  for p in "$PWD/.venv/bin/python" python3 python; do
    if command -v "$p" >/dev/null 2>&1 && "$p" -c 'import boto3' >/dev/null 2>&1; then
      PY_BIN="$p"; break
    fi
  done
fi
if [ -z "${PY_BIN:-}" ]; then
  echo "✗ No python with boto3 found. Create one:"
  echo "    python3 -m venv .venv && .venv/bin/pip install -r scripts/requirements.txt"
  echo "  Then rerun this script (it picks up .venv/bin/python automatically)."
  exit 1
fi
export PY_BIN

echo "Tools: aws=$AWS"
echo "      container=$DOCKER$(command -v "$DOCKER" >/dev/null 2>&1 || echo '  (not found → remote CodeBuild build)')"
echo "      python=$PY_BIN"

exec bash scripts/deploy.sh "$@"
