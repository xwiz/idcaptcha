FROM node:22-bookworm-slim AS build

WORKDIR /app

RUN corepack enable

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/demo-site/package.json apps/demo-site/package.json

RUN pnpm install --frozen-lockfile --filter @idcaptcha/demo-site...

COPY apps/demo-site apps/demo-site

RUN pnpm -C apps/demo-site build

FROM nginx:1.27-alpine

COPY --from=build /app/apps/demo-site/dist /usr/share/nginx/html

EXPOSE 80
