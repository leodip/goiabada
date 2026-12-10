# The docs image. Built from the repository root, not from site/, because the
# build reads the repository's src/: the shipped-link check reads its code.
#
#   docker build -f site/Dockerfile -t goiabada-docs .
#
# Site/Dockerfile.dockerignore keeps the context to site/ and src/.

# The bases' registry: Docker Hub's library by default, so the Docs workflow's build, or anyone's
# own, builds on the images it always has. Check's docs job passes CI's mirror of them,
# --build-arg baseRegistry=ghcr.io/leodip/goiabada-ci, so it pulls nothing from Docker Hub (#867).
ARG baseRegistry=docker.io/library

# Dependencies and sources, with nothing built yet. CI runs the site checks'
# tests in this stage, so they run on the Node version the site is built with.
FROM ${baseRegistry}/node:26.15.0-alpine AS sources

WORKDIR /repo/site

COPY site/package.json site/package-lock.json ./
RUN npm ci

COPY src/ /repo/src/
COPY site/ ./

# Build the static site, with /llms.txt and /llms-full.txt. The build fails on a
# broken internal link or heading anchor, on a goiabada.dev link in src/ that
# names no built page, when the llms files disagree with the pages, and when the
# release version arguments are malformed or a page disagrees with them.
# docsVersion (without a leading v) and docsLaterChanges (true when past that
# release's commit) are handed to the site's build as DOCS_VERSION and
# DOCS_LATER_CHANGES; leaving both unset builds without a release line.
FROM sources AS builder

ARG docsVersion=
ARG docsLaterChanges=

RUN DOCS_VERSION="${docsVersion}" DOCS_LATER_CHANGES="${docsLaterChanges}" npm run build

# Pre-compress compressible text assets >= 1024 bytes so nginx serves them via
# gzip_static with distinct strong ETags and consistent Vary on 200 and 304,
# keeping a .gz file only when it is strictly smaller than the original.
# Astro copies public/ with the checkout's permissions, so make the built site
# readable to nginx's worker afterward.
RUN find /repo/site/dist -type f -size +1023c \
        \( -name '*.html' -o -name '*.css' -o -name '*.js' -o -name '*.json' -o -name '*.xml' -o -name '*.txt' -o -name '*.svg' \) \
        -exec sh -eu -c 'for f do gzip -k -9 "$f"; if [ "$(wc -c < "$f.gz")" -ge "$(wc -c < "$f")" ]; then rm -f "$f.gz"; fi; done' _ {} + \
    && chmod -R a+rX /repo/site/dist

# Production stage
FROM ${baseRegistry}/nginx:alpine

COPY site/nginx.conf /etc/nginx/conf.d/default.conf

COPY --from=builder /repo/site/dist /usr/share/nginx/html

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
