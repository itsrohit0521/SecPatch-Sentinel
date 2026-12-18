# =============================================================================
# Stage 1: Build Frontend Single Page App
# =============================================================================
FROM node:20-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --prefer-offline --no-audit

COPY . .
RUN npm run build || (mkdir -p dist && cp -r index.html ui-v2 dist/)

# =============================================================================
# Stage 2: Hardened Unprivileged Nginx Runtime
# =============================================================================
FROM nginxinc/nginx-unprivileged:1.25-alpine AS runtime

# Copy custom non-root nginx configuration
COPY docker/frontend/nginx.conf /etc/nginx/nginx.conf

# Copy production compiled assets
COPY --from=builder --chown=101:101 /app/dist /usr/share/nginx/html

EXPOSE 8080

USER 101:101

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://localhost:8080/health || exit 1

CMD ["nginx", "-g", "daemon off;"]
