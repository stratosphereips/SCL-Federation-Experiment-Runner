FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
# Force Python stdout/stderr to be unbuffered so logs flush immediately.
ENV PYTHONUNBUFFERED=1
# Reproducible LLM decoding (temperature=0 in source; seed best-effort).
ENV ARACNE_LLM_SEED=1337

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git \
        python3 \
        python3-pip \
        python3-venv \
        openssh-client cron \
        curl \
        wget \
        vim \
        nftables \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt

# Aracne from the thesis branch, pinned to a reviewed commit (reproducible).
# The branch now carries the connectivity-check + deterministic-decoding
# changes that used to be sed'd in here. The one remaining sed patches an
# INSTALLED DEPENDENCY (paramiko), not aracne source, so it stays post-install.
ARG ARACNE_REF=989ecde06949b10dabc317ccdeaafb17579c415f
RUN git clone https://github.com/stratosphereips/aracne.git \
    && cd aracne \
    && git checkout "$ARACNE_REF" \
    && python3 -m venv venv \
    && . venv/bin/activate \
    && pip install --upgrade pip \
    && pip install -r requirements.txt \
    && sed -i '/        chan.get_pty(term, width, height, width_pixels, height_pixels)/d' venv/lib/python3.*/site-packages/paramiko/client.py

COPY aracne/aracne-config.yaml /opt/aracne/config.yaml
COPY aracne/summarizerConfig.yml /opt/aracne/agent/config/summarizerConfig.yml
COPY .env                      /opt/aracne/.env
COPY aracne/attacker-entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
