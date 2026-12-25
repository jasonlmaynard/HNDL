# HNDL production image. Stage 1 compiles the console. Stage 2 only runs it.
# Harvest now. Risk coming. Jason Maynard. MIT License.
FROM node:22-bookworm-slim AS build

WORKDIR /app
COPY package.json package-lock.json ./
# Node 22 ships npm 10.9.9. This lockfile is npm 11, and npm 10 rejects it
# (Missing: lru-cache@11.6.6). Stay on the npm that wrote the lockfile.
RUN npm install -g npm@11.21.1 && npm ci
COPY . .

ENV NITRO_PRESET=node-server
# npm run puts node_modules/.bin on PATH. A bare `vite` spawn does not, and fails with ENOENT.
RUN npm run build:server

FROM node:22-bookworm-slim

LABEL org.opencontainers.image.title="HNDL" \
      org.opencontainers.image.description="Harvest now. Risk coming. TLS and post-quantum risk briefings." \
      org.opencontainers.image.authors="Jason Maynard" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --system hndl \
  && useradd --system --gid hndl --home-dir /app --shell /usr/sbin/nologin hndl

WORKDIR /app
COPY --from=build --chown=hndl:hndl /app/.output ./.output
COPY --from=build --chown=hndl:hndl /app/scanner ./scanner

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8080
ENV SCAN_ALLOW_PRIVATE=1

EXPOSE 8080
USER hndl

# Compiled Nitro server. Private ranges are accepted, up to 4,096 listeners.
# The shell collector is /app/scanner/hndl_assess.py.
CMD ["node", ".output/server/index.mjs"]
