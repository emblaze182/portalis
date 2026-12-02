# The daphnis relay (moqt-relay), built from a git archive of the daphnis repository
# at a pinned commit. daphnis itself is never changed: build.sh
# exports the commit into a temporary build context.
# Same base image as daphnis's own build (docker/dev.Dockerfile, pinned by digest).
FROM rust:1.91-bookworm@sha256:c1e5f19e773b7878c3f7a805dd00a495e747acbdc76fb2337a4ebf0418896b33 AS build
WORKDIR /com
COPY . .
RUN cargo build --release --locked -p moqt-relay --bin moqt-relay

FROM debian:bookworm-slim
COPY --from=build /com/target/release/moqt-relay /usr/local/bin/moqt-relay
ENTRYPOINT ["moqt-relay"]
