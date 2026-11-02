# syntax=docker/dockerfile:1

# --- build -------------------------------------------------------------------
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Without it the image is the version named in cmd/tempeh/main.go.
ARG VERSION
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w ${VERSION:+-X main.version=${VERSION}}" -o /out/tempeh ./cmd/tempeh

# Bundle the SigmaHQ webserver/proxy rules. Set SIGMA_SYNC=false for an
# offline build; the local example rules are always included.
ARG SIGMA_SYNC=true
ARG SIGMA_URL=https://github.com/SigmaHQ/sigma/archive/refs/heads/master.tar.gz
RUN mkdir -p /out/rules/sigma /out/data \
 && cp -r rules/sigma/local /out/rules/sigma/ \
 && if [ "$SIGMA_SYNC" = "true" ]; then \
      /out/tempeh sigma sync -url "$SIGMA_URL" -dest /out/rules/sigma/sigmahq \
      || echo "WARNING: Sigma sync failed, image contains local rules only"; \
    fi

# --- kernel enforcer (optional) ---------------------------------------------
# docker build --target enforcer -t tempeh-enforcer .
# Runs `tempeh enforce`: needs nft, host networking and CAP_NET_ADMIN, so it
# is a separate image and container; tempeh itself stays unprivileged.
FROM alpine:3.22 AS enforcer
RUN apk add --no-cache nftables
COPY --from=build /out/tempeh /usr/local/bin/tempeh
ENTRYPOINT ["tempeh", "enforce"]

# --- runtime (default target) -----------------------------------------------
# distroless/static: no shell, no package manager, runs as uid 65532.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tempeh /usr/local/bin/tempeh
COPY --from=build /out/rules /etc/tempeh/rules
COPY policies /etc/tempeh/policies
COPY deploy/tempeh.yaml /etc/tempeh/tempeh.yaml
COPY --from=build --chown=nonroot:nonroot /out/data /data

ENV TEMPEH_CONFIG=/etc/tempeh/tempeh.yaml
EXPOSE 8080 8443 9000 9100
VOLUME /data
HEALTHCHECK --interval=15s --timeout=3s CMD ["tempeh", "health"]
ENTRYPOINT ["tempeh"]
CMD ["run"]
