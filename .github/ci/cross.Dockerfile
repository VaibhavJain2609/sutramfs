# Ubuntu 24.04 Cross image (linux/amd64), with the ARM64 GNU linker and QEMU.
FROM ghcr.io/cross-rs/aarch64-unknown-linux-gnu@sha256:e4282d342409fc341e55ae435d04816a9b0d40982ab32109d9522bf2e33e9c5e

# sutram-fsd's build script runs protoc on the container host architecture.
RUN apt-get update \
    && apt-get install -y --no-install-recommends protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*
