# The build context is the **project root** (both the tools/ and docker/ subtrees are needed):
#   finch build -f docker/Dockerfile -t wecom-mcp:dev .
#
# AgentCore Runtime supports only ARM64, and the image must be built on an ARM64 machine
# (on x86_64 without emulation the build fails with "exec /bin/sh: exec format error").
#
# Node 24 to match the Lambda runtime. The container is not bound by Lambda's runtime deprecation policy (we own the image),
# but upstream LTS maintenance for Node 20 has also ended, and keeping one version avoids two versions drifting apart.
FROM --platform=linux/arm64 node:24-alpine

# Apply the latest Alpine security fixes even when the build host has an older cached base image.
RUN apk upgrade --no-cache

# The wecom-cli linux-arm64 package is a statically linked, stripped ELF aarch64 binary,
# so the container needs no extra runtime dependencies. Tested: it runs as-is on alpine (musl, no glibc).
# The platform binary comes from optionalDependencies; if the npm config disables optional deps it is silently missing,
# so the platform package is installed again explicitly as a fallback (we have seen a host end up with only the shim installed).
ARG WECOM_CLI_VERSION=1.3.4
RUN npm install -g --no-fund --no-audit \
      "@wecom/cli@${WECOM_CLI_VERSION}" \
      "@wecom/cli-linux-arm64@${WECOM_CLI_VERSION}" \
 && wecom-cli --version

WORKDIR /app

COPY docker/package.json docker/package-lock.json ./
RUN npm ci --omit=dev --no-fund --no-audit \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /root/.npm
# npm and corepack are only needed to install packages. They are removed from the runtime image,
# which starts with `node server.js` and never calls npm; this also removes npm's own bundled
# dependencies from the image's attack surface.

COPY docker/server.js ./
COPY docker/lib ./lib

# Generate the tool catalog at build time: 13 service --schema calls plus one method --schema call per method.
# ⚠ The CLI fetches the method catalog from the WeCom server, so it is not pinned by CLI version: the same CLI version built
# at different times can get a different set of methods (tested: 94 in 2026-08, 98 in early 2026-12, 100 on 2026-12-11).
# The catalog also has a group of advanced sheet.* methods (63 as tested on 2026-12-11, out of 163 in the catalog) whose schema requires an authorized CLI.
# There is no credential at build time, so they are skipped and do not appear in the tool catalog.
# Python is only needed for these two build scripts, so it is installed and removed in the same step.
COPY tools ./tools
COPY schemas/tier1.txt ./schemas/tier1.txt
RUN apk add --no-cache --virtual .build-python python3 \
 && python3 tools/extract-schemas.py /app/schemas \
 && python3 tools/to_mcp_schema.py /app/schemas --tier1 /app/schemas/tier1.txt \
 && rm -rf /app/schemas/methods \
 && apk del .build-python
# (raw per-method schemas are an intermediate artifact and are not shipped in the image)

# Credentials are materialized to tmpfs (directory 0700 / files 0600). The CLI's cwd must also be writable:
# --output-qrcode accepts only a path relative to the current directory.
ENV WECOM_TMP_ROOT=/tmp/wc \
    WECOM_SCHEMA_DIR=/app/schemas \
    WECOM_SECRETS_PROVIDER=aws \
    NODE_ENV=production \
    PORT=8000

RUN mkdir -p /tmp/wc && chown -R node:node /tmp/wc /app
USER node

# AgentCore Runtime probes port 8000, not 8080. If you change this, update the default in server.js too.
EXPOSE 8000
CMD ["node", "server.js"]
