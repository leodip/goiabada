# The test app as a small Node server: Next.js's standalone output. Configuration comes from the
# environment at run time (see .env.example), so one image serves any deployment.

# The bases' registry: Docker Hub's library by default, so anyone's own docker build builds on the
# images it always has. Check's Test app job and the e2e server pass CI's mirror of them,
# --build-arg baseRegistry=ghcr.io/leodip/goiabada-ci, so neither pulls from Docker Hub (#867).
ARG baseRegistry=docker.io/library

# Dependencies and sources, with nothing built yet. CI runs `npm test` in this stage, so the tests
# run on the Node version the image is built with.
FROM ${baseRegistry}/node:26.15.0-alpine AS sources
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .

FROM sources AS build
RUN npm run build

FROM ${baseRegistry}/node:26.15.0-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=3000 HOSTNAME=0.0.0.0
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
USER node
EXPOSE 3000
CMD ["node", "server.js"]
