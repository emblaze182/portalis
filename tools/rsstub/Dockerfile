# Built by tools/rsstub/build.sh from a context holding this crate (rsstub/)
# and a git archive of the pinned daphnis commit (com/).
FROM rust:1.91-bookworm@sha256:c1e5f19e773b7878c3f7a805dd00a495e747acbdc76fb2337a4ebf0418896b33 AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p rsstub

FROM debian:bookworm-slim
COPY --from=build /src/target/release/rsstub /usr/local/bin/rsstub
ENV DATA_DIR=/data
CMD ["rsstub"]
