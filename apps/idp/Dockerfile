FROM node:22-bookworm-slim AS build

WORKDIR /app

RUN corepack enable

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/idp/package.json apps/idp/package.json

RUN pnpm install --frozen-lockfile --filter @idcaptcha/idp...

COPY apps/idp apps/idp

RUN pnpm -C apps/idp build

FROM node:22-bookworm-slim

WORKDIR /app
ENV NODE_ENV=production

COPY --from=build /app/apps/idp/dist apps/idp/dist
COPY --from=build /app/apps/idp/public apps/idp/public
COPY --from=build /app/apps/idp/package.json apps/idp/package.json
COPY --from=build /app/node_modules node_modules
COPY --from=build /app/package.json package.json

EXPOSE 3000

CMD ["node", "apps/idp/dist/server.js"]
