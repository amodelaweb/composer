# Composer: build, test and run on Linux.
#   podman build -t composer .                 # runtime image
#   podman run -d -p 8787:8787 --security-opt seccomp=unconfined -v ./plugins:/etc/composer/plugins:ro \
#     -e COMPOSER_DEV_TOKEN=… composer           # bubblewrap needs user namespaces
#   podman build --target test -t composer-test .  &&  podman run --rm --security-opt seccomp=unconfined composer-test

FROM docker.io/library/rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY official official
RUN cargo build --release --locked

# Test stage: the suite, with bubblewrap and curl so the Linux sandbox tests run for real.
FROM build AS test
RUN apt-get update && apt-get install -y --no-install-recommends bubblewrap curl && rm -rf /var/lib/apt/lists/*
RUN useradd -m tester && chown -R tester /src /usr/local/cargo
USER tester
CMD ["cargo", "test", "--release", "--locked"]

FROM docker.io/library/debian:bookworm-slim
# bubblewrap: the executor sandbox. git: `composer add <git url>`. Add nodejs for npx-based upstreams.
RUN apt-get update && apt-get install -y --no-install-recommends bubblewrap ca-certificates git && rm -rf /var/lib/apt/lists/*
# Fixed uid, so a host data directory can be owned by it: chown 10001 <dir>.
RUN useradd --system --uid 10001 --home /var/lib/composer --create-home composer
COPY --from=build /src/target/release/composer /usr/local/bin/composer
USER composer
WORKDIR /var/lib/composer
ENV COMPOSER_ADDR=0.0.0.0:8787 COMPOSER_PLUGINS=/etc/composer/plugins COMPOSER_STORE=sqlite:/var/lib/composer/composer.db \
    COMPOSER_RUN_LOG=/var/lib/composer/runs.jsonl
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/composer"]
