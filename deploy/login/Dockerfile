# Our own build of Zitadel's login pages (ADR-003): Zitadel's image, pinned by
# digest, with Alpine's security updates as of the build and the package
# managers taken out. Nothing else changes: the same files, user, entry point,
# working folder, settings and health check as Zitadel ships (the Login image
# workflow proves it before anything is pushed).
#
# Why: Zitadel's image is rebuilt only with its own releases, so Alpine's fixes
# (OpenSSL, busybox) reach it weeks late, and it carries npm, whose bundled
# packages (tar) had 20 high findings (22 in v4.22.0), though the login runs `node
# apps/login/server.js` and never npm. Built from main only, by hand, by the
# Login image workflow (.github/workflows/login-image.yml), which signs it as the
# app's image is signed; the deploy check (deploy/image/verify.ts) accepts it
# only with that workflow's signature at the commit its tag names.
#
# One input is not pinned, as in the app's Dockerfile: Alpine's security updates
# as of the build, chosen over repeatable bytes (ADR-001 Amendment S77; Alpine
# keeps only each package's newest release, so a pinned package version would
# stop building at its next fix). Dependabot moves the line below with Zitadel;
# a check keeps its version Zitadel's (tooling/checks/images.test.ts).
FROM ghcr.io/zitadel/zitadel-login:v4.22.0@sha256:15f547506223991daf840057ab5e220e528e53576a8ce01f7178902901250d8f

ARG AGENTX_RELEASE=local
LABEL org.opencontainers.image.source="https://github.com/shahbaz242630/agent-x" \
  org.opencontainers.image.revision="${AGENTX_RELEASE}" \
  org.opencontainers.image.description="Agent X: Zitadel's login pages with Alpine's security updates and no package managers"

# As root for the upgrade alone, then back to Zitadel's own unprivileged user.
USER root
RUN apk upgrade --no-cache \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-* \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg
USER nextjs
