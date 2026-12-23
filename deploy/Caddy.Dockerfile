# Official Caddy, minus the cap_net_bind_service file capability. We only listen on unprivileged
# ports, and the capability would otherwise conflict with no-new-privileges + cap_drop ALL.
FROM caddy:2.10-alpine
RUN apk add --no-cache libcap \
 && setcap -r /usr/bin/caddy \
 && apk del libcap
