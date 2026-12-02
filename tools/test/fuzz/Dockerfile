# The fuzz image: clang with libFuzzer and the sanitizers, openssl and
# Python for the seeds. The sources come in read-only at run time (run.sh).
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang-16 libclang-rt-16-dev llvm-16 openssl python3 \
 && rm -rf /var/lib/apt/lists/*
ENV PATH=/usr/lib/llvm-16/bin:$PATH
