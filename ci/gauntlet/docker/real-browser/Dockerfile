# Optional real-browser layer for the full-task image (BP-T186b). Never gating.
# Adds Debian's Chromium and the reference browser driver, pinned by the lockfile beside this
# file. The driver is told to use the system Chromium, so it downloads no browser of its own.
ARG BASE
FROM ${BASE}
USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
# Chromium's own sandbox cannot start in the capability-free agent container, so the lane's
# browser runs through this launcher. The container is the boundary the sandbox would have been.
RUN printf '#!/bin/sh\nexec /usr/bin/chromium --no-sandbox "$@"\n' > /usr/local/bin/chromium-container \
 && chmod 0755 /usr/local/bin/chromium-container
COPY package.json package-lock.json /opt/driver/
RUN cd /opt/driver && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci --no-audit --no-fund --ignore-scripts \
 && chmod -R a+rX /opt/driver
USER ft
ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
