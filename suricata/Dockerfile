FROM jasonish/suricata:latest

LABEL maintainer="SIEM-AI Project"

COPY suricata.yaml /etc/suricata/suricata.yaml
COPY rules/local.rules /etc/suricata/rules/local.rules

RUN mkdir -p /var/log/suricata

CMD ["suricata", "-c", "/etc/suricata/suricata.yaml", "-i", "ens33", "--af-packet", "-v"]
