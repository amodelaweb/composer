# Composer: build, test and run on Linux.
#   podman build -t composer .                 # runtime image
#   podman run -d -p 8787:8787 --security-opt seccomp=unconfined -v ./plugins:/etc/composer/plugins:ro \
#     -e COMPOSER_DEV_TOKEN=… composer           # bubblewrap needs user namespaces
#   podman build --target test -t composer-test .  &&  podman run --rm --security-opt seccomp=unconfined composer-test

FROM docker.io/library/rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY crates crates
COPY proto proto
COPY official official
RUN cargo build --release --locked

# Test stage: the suite, with bubblewrap and curl so the Linux sandbox tests run for real.
FROM build AS test
RUN apt-get update && apt-get install -y --no-install-recommends bubblewrap curl && rm -rf /var/lib/apt/lists/*
RUN useradd -m tester && chown -R tester /src /usr/local/cargo
USER tester
CMD ["cargo", "test", "--release", "--locked"]

# gVisor (runsc): the jail plugin processes run in. Pinned and checked against its digest.
FROM docker.io/library/debian:bookworm-slim AS gvisor
ARG TARGETARCH
ARG GVISOR=20261207.4
RUN apt-get update && apt-get install -y --no-install-recommends bzip2 ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN set -eu; arch=$(case "${TARGETARCH:-$(dpkg --print-architecture)}" in amd64) echo x86_64;; arm64) echo aarch64;; esac); \
    case "$arch" in \
      x86_64) sum=acef18193eb7922ce0b3eb04c8b958779a34eec4f198ad00e16774930c80ce9ddd999fa3e2f34bbe8323c51c9688a98ba063baa835b75e95ec56e7f6302332c9;; \
      aarch64) sum=388797ad67ba4960fec2a233d491232b7296b52eb9d1e8f4c6e79e78cd9382ac6728e97b16af4328187ab64b9637a35687e9f7e2eaa401ad1b98565e0ce21e42;; \
    esac; \
    curl -fsSLo /tmp/gvisor.tar.bz2 "https://storage.googleapis.com/gvisor/releases/release/${GVISOR}/${arch}/gvisor.tar.bz2"; \
    echo "$sum  /tmp/gvisor.tar.bz2" | sha512sum -c -; \
    mkdir /gvisor && tar -xjf /tmp/gvisor.tar.bz2 -C /gvisor runsc gvisor-bin
# crane: pulls the image a server declares (`upstream.image`) and flattens it into the root
# filesystem gVisor runs it on. Pinned and checked against the release's checksums.
ARG CRANE=v0.22.1
RUN set -eu; arch=$(case "${TARGETARCH:-$(dpkg --print-architecture)}" in amd64) echo x86_64;; arm64) echo arm64;; esac); \
    case "$arch" in \
      x86_64) sum=0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0;; \
      arm64) sum=898c0cff975f898a33e8c4580bdafb0e7c02c7faa33374e946762f97c4ab7110;; \
    esac; \
    curl -fsSLo /tmp/crane.tar.gz "https://github.com/google/go-containerregistry/releases/download/${CRANE}/go-containerregistry_Linux_${arch}.tar.gz"; \
    echo "$sum  /tmp/crane.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/crane.tar.gz -C /gvisor crane

FROM docker.io/library/debian:bookworm-slim
# bubblewrap: the executor sandbox. git: `composer add <git url>`.
RUN apt-get update && apt-get install -y --no-install-recommends bubblewrap ca-certificates git && rm -rf /var/lib/apt/lists/*
# Stdio upstreams are mostly `npx …`, `uvx …` or `bunx …`: Node (24, which some servers such as totem require), uv and Bun from their official images.
COPY --from=docker.io/library/node:24-bookworm-slim /usr/local/bin/node /usr/local/bin/node
COPY --from=docker.io/library/node:24-bookworm-slim /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
# TypeScript checks snippets before they run and scripts before they are saved; the same version
# as TYPESCRIPT in src/lint.rs.
RUN npm install -g typescript@7.0.2 && tsc --version
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/
# Bun, for tools shipped as Bun scripts (e.g. `bunx @crafter/rappi-cli mcp`).
COPY --from=docker.io/oven/bun:1-debian /usr/local/bin/bun /usr/local/bin/bun
RUN ln -s bun /usr/local/bin/bunx
# Fixed uid, so a host data directory can be owned by it: chown 10001 <dir>.
RUN useradd --system --uid 10001 --home /var/lib/composer --create-home composer
COPY --from=gvisor /gvisor/ /usr/local/bin/
COPY --from=build /src/target/release/composer /usr/local/bin/composer
USER composer
WORKDIR /var/lib/composer
ENV COMPOSER_ADDR=0.0.0.0:8787 COMPOSER_PLUGINS=/var/lib/composer/plugins COMPOSER_STORE=sqlite:/var/lib/composer/composer.db \
    COMPOSER_RUN_LOG=/var/lib/composer/runs.jsonl
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/composer"]
