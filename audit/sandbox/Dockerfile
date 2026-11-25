# Clearward fix sandbox: client code runs only in here (design §8, review round 3 "own security").
# Runtime flags (set by harness/sandbox.py, not here): --network none, --cap-drop ALL, no-new-privileges,
# --read-only root, tmpfs /tmp, pids/memory/cpu limits, non-root user, only the work copy mounted.
FROM node:20-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pip python3-venv git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 10001 runner
USER 10001
WORKDIR /work
ENV HOME=/tmp CI=1 NEXT_TELEMETRY_DISABLED=1 npm_config_update_notifier=false
