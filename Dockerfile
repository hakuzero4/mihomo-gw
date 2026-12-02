FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata nftables iproute2

WORKDIR /app

COPY build/mihomo-gw /usr/local/bin/mihomo-gw
COPY assets/mihomo /usr/local/bin/mihomo
COPY assets/ui /usr/share/mihomo-gw/ui
COPY assets/geodata /usr/share/mihomo-gw/geodata
COPY assets/rules /usr/share/mihomo-gw/rules
COPY panel /app/panel

RUN chmod +x /usr/local/bin/mihomo-gw /usr/local/bin/mihomo

ENV DATA_DIR=/data \
    PANEL_PORT=7777 \
    PANEL_HTML=/app/panel/index.html \
    MIHOMO_BIN=/usr/local/bin/mihomo \
    BUNDLED_UI_DIR=/usr/share/mihomo-gw/ui \
    TZ=Asia/Shanghai

VOLUME ["/data"]
EXPOSE 53/tcp 53/udp 7777/tcp 7890/tcp 7890/udp 7896/tcp 7896/udp 9090/tcp

ENTRYPOINT ["/usr/local/bin/mihomo-gw"]
