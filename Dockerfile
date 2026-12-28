FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
COPY api/package.json api/
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force
COPY api api
# El código queda a nombre de root: el proceso puede leerlo, no modificarlo.
USER node
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD wget -qO- http://127.0.0.1:4000/health || exit 1
CMD ["node", "api/src/server.js"]
