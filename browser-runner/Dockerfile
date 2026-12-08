# RedWitness browser runner (optional, profile "browser"): headless Chromium driven by playwright-core for web_chat targets.
FROM node:22-bookworm-slim
# upgrade: security fixes Debian published after the base image was built (Chromium among them).
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends chromium fonts-liberation && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/runner
COPY package.json package-lock.json ./
# npm is only needed for this install: it is removed in the same layer, so it is not in the image (the runner runs with node alone).
RUN npm ci --omit=dev && npm cache clean --force \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
           /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg /root/.npm
COPY server.mjs ./
ENV CHROMIUM=/usr/bin/chromium PORT=9500 NODE_ENV=production
USER node
EXPOSE 9500
CMD ["node", "server.mjs"]
