# Built by tools/fwservice/build.sh from a context holding this crate
# (fwservice/) and a git archive of the pinned daphnis commit (com/).
FROM rust:1.91-bookworm@sha256:c1e5f19e773b7878c3f7a805dd00a495e747acbdc76fb2337a4ebf0418896b33 AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p fwservice

FROM debian:bookworm-slim
COPY --from=build /src/target/release/fwservice /usr/local/bin/fwservice
ENV DATA_DIR=/data FW_DIR=/fw
CMD ["fwservice"]
