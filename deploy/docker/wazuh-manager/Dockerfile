ARG WAZUH_VERSION=4.9.2
FROM wazuh/wazuh-manager:${WAZUH_VERSION}

COPY 99-fibratus-rules /etc/cont-init.d/99-fibratus-rules
RUN chmod +x /etc/cont-init.d/99-fibratus-rules
