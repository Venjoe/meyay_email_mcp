# syntax=docker/dockerfile:1

# Everything is JavaScript, so this stage runs on the building computer for every target platform
FROM --platform=$BUILDPLATFORM node:24-bookworm-slim AS builder
WORKDIR /build

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src ./src
COPY scripts ./scripts
RUN npm run build && npm prune --omit=dev

# /app as it will be in the image, with the same command as the npm package
RUN mkdir -p /out/app/bin /out/app/config /out/app/data /out/app/certs \
    && mv package.json package-lock.json node_modules dist scripts /out/app/ \
    && rm /out/app/scripts/dev.mjs \
    && chmod +x /out/app/scripts/meyay-email-mcp.mjs \
    && ln -s ../scripts/meyay-email-mcp.mjs /out/app/bin/meyay-email-mcp

FROM node:24-bookworm-slim AS runtime
LABEL org.opencontainers.image.source="https://github.com/Venjoe/meyay_email_mcp" \
      org.opencontainers.image.description="Self-hosted multi-mailbox email MCP server" \
      org.opencontainers.image.licenses="MIT"
# Run as the image's built-in `node` user (UID/GID 1000), which matches the first user on most Linux hosts,
# usually the one owning the bind-mounted data/, config/, and certs/. Override with APP_UID/APP_GID in compose.
# There is no RUN in this stage, so that no emulator is needed to build for another platform.
COPY --from=builder --chown=node:node /out/ /
WORKDIR /app

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=3840
ENV DOCKER_CONTAINER=true
ENV PATH=/app/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

USER node
EXPOSE 3840

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3840) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "dist/index.js"]
