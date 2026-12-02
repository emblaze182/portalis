# Test call service, built against daphnis's MoQT crates (build.sh puts
# them next to it). Same base image as daphnis's own build.
FROM rust:1.91-bookworm@sha256:c1e5f19e773b7878c3f7a805dd00a495e747acbdc76fb2337a4ebf0418896b33 AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p testcall

FROM debian:bookworm-slim
COPY --from=build /src/target/release/testcall /usr/local/bin/testcall
ENV DATA_DIR=/data STATE_DIR=/state
CMD ["testcall"]
