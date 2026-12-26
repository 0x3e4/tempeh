# syntax=docker/dockerfile:1

# The documentation the dashboard serves under docs/ is built into the
# image; --build-arg DOCS=off leaves it out (no MkDocs, nothing fetched).
ARG DOCS=on

# --- build -------------------------------------------------------------------
# Runs on the building machine's architecture; Go compiles for the image's.
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

# Bundle the SigmaHQ webserver/proxy rules. Set SIGMA_SYNC=false (and
# DOCS=off) for an offline build; the local example rules are always
# included. The archive is not signed, so the rules in sigmahq/ run in
# shadow mode until the runtime sync (sigma.sync) brings them, or a mode
# set for them enforces them; the dir name sigmahq is what marks them.
ARG SIGMA_SYNC=true
ARG SIGMA_URL=https://github.com/SigmaHQ/sigma/archive/refs/heads/master.tar.gz
RUN mkdir -p /out/rules/sigma /out/data \
 && cp -r rules/sigma/local /out/rules/sigma/ \
 && if [ "$SIGMA_SYNC" = "true" ]; then \
      CGO_ENABLED=0 go run -trimpath ./cmd/tempeh sigma sync -url "$SIGMA_URL" -dest /out/rules/sigma/sigmahq \
      || echo "WARNING: Sigma sync failed, image contains local rules only"; \
    fi

# Without it the image is the version named in cmd/tempeh/main.go.
ARG VERSION
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w ${VERSION:+-X main.version=${VERSION}}" -o /out/tempeh ./cmd/tempeh

# --- kernel enforcer (optional) ---------------------------------------------
# docker build --target enforcer -t tempeh-enforcer .
# Runs `tempeh enforce`: needs nft, host networking and CAP_NET_ADMIN, so it
# is a separate image and container; tempeh itself stays unprivileged.
FROM alpine:3.22 AS enforcer
RUN apk add --no-cache nftables
COPY --from=build /out/tempeh /usr/local/bin/tempeh
ENTRYPOINT ["tempeh", "enforce"]

# --- documentation (optional) ------------------------------------------------
# docker build --target docs -t tempeh-docs .
# The documentation site, built from docs/ (scripts/docs.sh) and served
# by nginx; nothing on it loads from elsewhere. setup.sh offers to host it.
# Material for MkDocs reaches its end of life in May 2027; Zensical, its
# successor, reads the same mkdocs.yml.
FROM --platform=$BUILDPLATFORM squidfunk/mkdocs-material:9.8.2 AS docs-build
ENV NO_MKDOCS_2_WARNING=1
# Where the site is served, when that is under a path:
# --build-arg DOCS_SITE_URL=https://example.com/docs/
ARG DOCS_SITE_URL
WORKDIR /src
COPY mkdocs.yml ./
COPY docs ./docs
COPY scripts/docs.sh scripts/docs.awk ./scripts/
COPY internal/api/dashboard/fonts ./internal/api/dashboard/fonts
ADD --checksum=sha256:581ed7d74bd9048d0e3a91363927d72ef22942d7722546b27f7cc29e35390eb8 \
    https://cdn.jsdelivr.net/npm/mermaid@11.17.2/dist/mermaid.min.js build/cache/mermaid-11.17.2.min.js
RUN sh scripts/docs.sh && mkdocs build --strict

FROM nginx:1.31.11-alpine-slim AS docs
COPY deploy/docs-nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=docs-build /src/build/site /usr/share/nginx/html

# The site for the runtime image, or an empty folder with DOCS=off.
FROM docs-build AS docs-on
FROM --platform=$BUILDPLATFORM alpine:3.22 AS docs-off
RUN mkdir -p /src/build/site
FROM docs-${DOCS} AS docs-site

# --- runtime (default target) -----------------------------------------------
# distroless/static: no shell, no package manager, runs as uid 65532.
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/tempeh /usr/local/bin/tempeh
COPY --from=build /out/rules /etc/tempeh/rules
COPY policies /etc/tempeh/policies
COPY deploy/tempeh.yaml /etc/tempeh/tempeh.yaml
COPY --from=docs-site /src/build/site /usr/share/tempeh/docs
COPY --from=build --chown=nonroot:nonroot /out/data /data

ENV TEMPEH_CONFIG=/etc/tempeh/tempeh.yaml
EXPOSE 8080 8443 9000 9100
VOLUME /data
HEALTHCHECK --interval=15s --timeout=3s CMD ["tempeh", "health"]
ENTRYPOINT ["tempeh"]
CMD ["run"]
