FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine AS investigation
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
WORKDIR /build
COPY investigation/go.mod investigation/go.sum ./
RUN go mod download
COPY investigation/ ./
RUN export GOARM="${TARGETVARIANT#v}"; \
    if [ "$TARGETARCH" != arm ]; then unset GOARM; fi; \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -ldflags="-s -w" -o /out/investigation .
FROM alpine:3.23 AS builder

RUN apk upgrade --no-cache && apk add --no-cache \
        build-base \
        libmaxminddb-dev \
        ncurses-dev \
        musl-locales \   
        gettext-dev

# download goaccess
WORKDIR /goaccess-temp
COPY /assests/goaccess/goaccess-1.12.tar.gz goaccess.tar.gz

# set up goacess-debug
WORKDIR /goaccess-debug
RUN cp /goaccess-temp/goaccess.tar.gz .
RUN tar --strip-components=1  -xzvf goaccess.tar.gz
RUN ./configure --enable-utf8 --enable-geoip=mmdb --with-getline --enable-debug
RUN make -j2
RUN make -j2 install

# set up goacess
WORKDIR /goaccess
RUN cp /goaccess-temp/goaccess.tar.gz .
RUN tar --strip-components=1  -xzvf goaccess.tar.gz
RUN sed -i "s/GWSocket<\/a>/GWSocket<\/a> \/ <a href='https:\/\/tiny.one\/xgoan'>GOAN<\/a> <span>v1.1.41<\/span>/" /goaccess/resources/tpls.html
RUN sed -i "s/bottom: 190px/bottom: 260px/" /goaccess/resources/css/app.css
RUN ./configure --enable-utf8 --enable-geoip=mmdb --with-getline
RUN make -j2
RUN make -j2 install

FROM alpine:3.23
RUN apk upgrade --no-cache && apk add --no-cache \
        bash \
        nginx \
        tini \
        wget \
        curl \
        apache2-utils\
        libmaxminddb \
        tzdata \        
        gettext \
        musl-locales \
        ncurses && \
    rm -rf /var/lib/apt/lists/* && \
    rm /etc/nginx/nginx.conf

COPY --from=builder /goaccess-debug /goaccess-debug
COPY --from=builder /goaccess /goaccess
COPY --from=builder /usr/local/share/locale /usr/local/share/locale

COPY /resources/goaccess/goaccess.conf /goaccess-config/goaccess.conf.bak
COPY /assests/maxmind/GeoLite2-City.mmdb /goaccess-config/GeoLite2-City.mmdb
COPY /assests/maxmind/GeoLite2-ASN.mmdb /goaccess-config/GeoLite2-ASN.mmdb
COPY /assests/maxmind/GeoLite2-Country.mmdb /goaccess-config/GeoLite2-Country.mmdb

# set up nginx
COPY /resources/nginx/nginx.conf /etc/nginx/goaccess.conf.template
COPY /resources/nginx/*-*.conf /etc/nginx/
COPY --from=investigation /out/investigation /usr/local/bin/goaccess-investigation
COPY LICENSE /usr/share/licenses/goaccess-wrapper/LICENSE
COPY --from=builder /goaccess/COPYING /usr/share/licenses/goaccess/COPYING
ADD /resources/nginx/.htpasswd /opt/auth/.htpasswd

# goaccess logs
WORKDIR /goaccess-logs

WORKDIR /goan
ADD /resources/scripts/funcs funcs
ADD /resources/scripts/logs logs
COPY /resources/scripts/start.sh start.sh
RUN chmod +x start.sh

# store archives
RUN addgroup -S -g 10001 goan && adduser -S -D -H -u 10001 -G goan goan \
    && mkdir -p /goaccess-logs/archives /var/www/html /opt/data/goaccess \
    && chown -R 10001:10001 /goaccess-logs /goaccess-config /var/www/html /opt/data /opt/auth
ENV INVESTIGATION_DATA=/opt/data/requests INVESTIGATION_CITY_DB=/goaccess-config/GeoLite2-City.mmdb INVESTIGATION_ASN_DB=/goaccess-config/GeoLite2-ASN.mmdb GOMEMLIMIT=88MiB GOMAXPROCS=1
LABEL org.opencontainers.image.source="https://github.com/Anon666333/goaccess-for-nginxproxymanager"
LABEL org.opencontainers.image.licenses="MIT"
USER 10001:10001
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 CMD curl -fsS --max-time 2 http://127.0.0.1:7880/__health || exit 1

VOLUME ["/opt/log"]

EXPOSE 7880
#CMD ["bash", "/goan/start.sh"]
ENTRYPOINT ["tini", "--", "/goan/start.sh"]