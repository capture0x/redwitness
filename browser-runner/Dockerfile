# RedWitness browser runner (optional, profile "browser"): headless Chromium driven by playwright-core for web_chat targets.
FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends chromium fonts-liberation && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/runner
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY server.mjs ./
ENV CHROMIUM=/usr/bin/chromium PORT=9500 NODE_ENV=production
USER node
EXPOSE 9500
CMD ["node", "server.mjs"]
