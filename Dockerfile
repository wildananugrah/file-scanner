FROM rust:1-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3t64 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home filescan \
 && install -d -o filescan -g filescan /var/lib/filescan
COPY --from=build /src/target/release/filescan /usr/local/bin/filescan
COPY rules /etc/filescan/rules
USER filescan
ENTRYPOINT ["filescan"]
CMD ["run"]
