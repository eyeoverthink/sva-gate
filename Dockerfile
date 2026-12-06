FROM node:22-alpine
WORKDIR /app
COPY . .
ENTRYPOINT ["node", "bin/sva-gate.js", "mcp"]
