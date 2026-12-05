# Alpine 3.12, which gets no more updates, by its digest: the XML library libxml2 and the commands that link it,
# /usr/bin/xmllint and /usr/bin/xmlcatalog, the Brotli library and its command /usr/bin/brotli, and Python and Git
# besides, whose packages take the image's SBOM above 64 KiB, the size above which vexplain stores a record's data
# gzipped.
FROM alpine:3.12@sha256:c75ac27b49326926b803b9ed43bf088bc220d22556de1bc5f72d742c91398f69
RUN apk add --no-cache brotli-libs libxml2 brotli libxml2-utils python3 git
