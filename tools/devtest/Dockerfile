FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
COPY --from=build /src/target/release/devtest /usr/local/bin/devtest
ENV DATA_DIR=/data
CMD ["devtest"]
