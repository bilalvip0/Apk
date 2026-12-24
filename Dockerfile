FROM node:20-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 openjdk-17-jre-headless ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .
RUN bash tools/get-libs.sh

ENV PORT=8080 DATA_DIR=/app/data COOKIE_SECURE=1 TRUST_PROXY=1 UNLOCK_SKIP_ZIPALIGN=1 JAVA_TOOL_OPTIONS=-Xmx256m
RUN mkdir -p /app/data
EXPOSE 8080
CMD ["node", "server.js"]
