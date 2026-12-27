FROM alpine:3.20

RUN apk add --no-cache ca-certificates curl

COPY xray /usr/local/bin/xray
COPY xray-pool /usr/local/bin/xray-pool
RUN chmod 755 /usr/local/bin/xray /usr/local/bin/xray-pool

ENV XRAY_POOL_DIR=/data
VOLUME ["/data"]
EXPOSE 8787 1080

ENTRYPOINT ["/usr/local/bin/xray-pool"]
