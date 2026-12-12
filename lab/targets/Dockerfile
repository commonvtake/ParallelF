# Toolchain for the educational targets. The image is built with network
# access; the checks then run in a container with --network none, a
# read-only root filesystem and no capabilities (scripts/lab/run-targets.sh).
FROM ubuntu:24.04
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      gcc libc6-dev clang libclang-rt-18-dev python3 \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 lab
USER lab
WORKDIR /home/lab
ENTRYPOINT ["python3", "/targets/run_checks.py"]
