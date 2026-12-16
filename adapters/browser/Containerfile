# composer-browser: the sign-in adapter, with Chromium.
#   podman build -t composer-browser adapters/browser
#   podman run --network host composer-browser      # listens on 127.0.0.1:8790 only

FROM docker.io/library/rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked

FROM docker.io/library/debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends chromium fonts-liberation ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10002 --create-home browser
COPY --from=build /src/target/release/composer-browser /usr/local/bin/composer-browser
USER browser
# Chromium's own sandbox needs user namespaces; where the container has none, set
# COMPOSER_CHROME_NO_SANDBOX=1 and let the container be the boundary.
ENV COMPOSER_CHROME=/usr/bin/chromium COMPOSER_BROWSER_ADDR=127.0.0.1:8790
ENTRYPOINT ["/usr/local/bin/composer-browser"]
