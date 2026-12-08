# RedWitness database: the official PostgreSQL 16 image plus the Alpine security fixes published after it was built (OpenSSL, libxml2,
# busybox...). Same server, same data directory: an existing database is used as it is.
FROM postgres:16-alpine
RUN apk upgrade --no-cache
