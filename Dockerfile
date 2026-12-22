# Version: 1.3.0
# Created: 2026-12-21 09:45:02 MSK
# Modified: 2026-12-21 22:36:03 MSK
# RU1 build agent. Direct TLS or trusted reverse-proxy mode.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client openssl putty-tools \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 ru1agent \
    && useradd --uid 10001 --gid 10001 --create-home \
       --home-dir /home/ru1agent --shell /usr/sbin/nologin ru1agent \
    && install -d -m 0755 -o ru1agent -g ru1agent /opt/ru1-agent/bin \
    && install -d -m 0755 -o root -g root /etc/ru1-agent \
    && install -d -m 0700 -o ru1agent -g ru1agent /var/lib/ru1-agent/jobs

COPY --chown=ru1agent:ru1agent agent.py /opt/ru1-agent/bin/agent.py
COPY --chown=ru1agent:ru1agent docker_entrypoint.py /opt/ru1-agent/bin/docker_entrypoint.py
COPY --chown=root:root allowlist.conf /etc/ru1-agent/allowlist.conf

USER 10001:10001
WORKDIR /var/lib/ru1-agent

EXPOSE 8443

ENTRYPOINT ["python3", "/opt/ru1-agent/bin/docker_entrypoint.py"]
CMD ["--bind", "0.0.0.0", "--port", "8443", "--token-file", "/run/ru1-agent/token", "--jobs", "/var/lib/ru1-agent/jobs", "--allowlist", "/etc/ru1-agent/allowlist.conf", "--cert", "/run/ru1-agent/agent-cert.pem", "--key", "/run/ru1-agent/agent-key.pem"]
