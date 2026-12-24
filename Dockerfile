# DeckNexus portal — multi-stage build, standalone Next.js output.
# Requires Node.js 22 (see .nvmrc / package.json engines).
# syntax=docker/dockerfile:1

FROM node:22-alpine AS deps
WORKDIR /app
RUN corepack enable
# pnpm workspace: every importer's manifest must be present or the
# frozen lockfile install fails (apps/web + plugins/decknexus).
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/web/package.json ./apps/web/package.json
COPY plugins/decknexus/package.json ./plugins/decknexus/package.json
RUN pnpm install --frozen-lockfile

FROM node:22-alpine AS builder
WORKDIR /app
RUN corepack enable
COPY --from=deps /app ./
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
ARG DECKNEXUS_BUILD_COMMIT=""
ENV DECKNEXUS_BUILD_COMMIT=${DECKNEXUS_BUILD_COMMIT}
RUN pnpm build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3100
# Non-root runtime user; state dir for group-rules/quarantine/policy files.
RUN addgroup -S -g 10001 decknexus \
 && adduser -S -u 10001 -G decknexus decknexus \
 && mkdir -p /var/lib/decknexus \
 && chown decknexus:decknexus /var/lib/decknexus
# Standalone bundle (outputFileTracingRoot = repo root) nests the server
# at apps/web/server.js; keep that layout — pnpm symlinks inside the
# bundle are depth-relative and flattening breaks module resolution.
COPY --from=builder --chown=decknexus:decknexus /app/apps/web/.next/standalone ./
COPY --from=builder --chown=decknexus:decknexus /app/apps/web/.next/static ./apps/web/.next/static
# public/ is optional in this repo; copy it if present in the build context
# by uncommenting the next line when a public/ directory is added.
# COPY --from=builder --chown=decknexus:decknexus /app/apps/web/public ./apps/web/public
USER decknexus
EXPOSE 3100
VOLUME ["/var/lib/decknexus"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3100/api/health | grep -q '"status":"ok"' || exit 1
CMD ["node", "apps/web/server.js"]
