# syntax=docker/dockerfile:1

FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS windows-downloads
WORKDIR /agent
COPY --link go.mod go.sum ./
RUN go mod download
RUN apk add --no-cache openssl
COPY --link cmd ./cmd
COPY --link internal ./internal
COPY --link config ./config
COPY --link scripts/build-windows-download.sh ./scripts/build-windows-download.sh
COPY --link scripts/embed-windows-version.sh ./scripts/embed-windows-version.sh
COPY --link scripts/windows-versioninfo ./scripts/windows-versioninfo
RUN sh scripts/build-windows-download.sh

FROM node:22.21.1-alpine@sha256:0340fa682d72068edf603c305bfbc10e23219fb0e40df58d9ea4d6f33a9798bf AS deps
WORKDIR /app
RUN --mount=type=bind,source=package.json,target=package.json \
    --mount=type=bind,source=package-lock.json,target=package-lock.json \
    --mount=type=cache,target=/root/.npm \
    npm ci

FROM node:22.21.1-alpine@sha256:0340fa682d72068edf603c305bfbc10e23219fb0e40df58d9ea4d6f33a9798bf AS build
WORKDIR /app
COPY --link package.json package-lock.json ./
COPY --link --from=deps /app/node_modules ./node_modules
COPY --link . .
COPY --link --from=windows-downloads /agent/public/downloads ./public/downloads
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build && npm run build:gateway

FROM node:22.21.1-alpine@sha256:0340fa682d72068edf603c305bfbc10e23219fb0e40df58d9ea4d6f33a9798bf AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000
RUN apk add --no-cache openssl
COPY --link --from=build --chown=1000:1000 /app/.next/standalone ./
COPY --link --from=build --chown=1000:1000 /app/.next/static ./.next/static
COPY --link --from=build --chown=1000:1000 /app/public ./public
COPY --link --from=build --chown=1000:1000 /app/config ./config
COPY --link --from=build --chown=1000:1000 /app/db ./db
COPY --link --from=build --chown=1000:1000 /app/src/pg-worker.mjs ./src/pg-worker.mjs
COPY --link --from=build --chown=1000:1000 /app/dist/gateway.mjs ./gateway.mjs
COPY --link --chown=1000:1000 docker/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD node -e "const role=process.env.USBC_ROLE||'all';const n=require('net');function gatewayUp(){return new Promise((resolve)=>{const s=n.connect(Number(process.env.USBC_AGENT_PORT||8443),'127.0.0.1');s.on('connect',()=>{s.end();resolve(true)});s.on('error',()=>resolve(false))})}(async()=>{if(role!=='console'&&!(await gatewayUp()))process.exit(1);if(role==='gateway')process.exit(0);const r=await fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/api/health');process.exit(r.ok?0:1)})().catch(()=>process.exit(1))"
ENTRYPOINT ["/entrypoint.sh"]

