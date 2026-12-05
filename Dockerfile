# Dark Radar MCP server (stdio). Without DARKRADAR_API_KEY lookups return the free masked summary.
FROM node:22-alpine
WORKDIR /app
COPY mcp/package.json mcp/package-lock.json* ./
RUN npm ci --omit=dev --ignore-scripts 2>/dev/null || npm install --omit=dev --ignore-scripts
COPY mcp/src ./src
USER node
ENTRYPOINT ["node", "src/index.mjs"]
