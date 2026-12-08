ARG BUILD_FROM
FROM ${BUILD_FROM}

# Wrapper liest die Add-on-Optionen und startet dann den offiziellen All-in-One-Entrypoint
COPY run.sh /run-addon.sh
RUN chmod 0755 /run-addon.sh

WORKDIR /app
ENTRYPOINT ["/run-addon.sh"]
