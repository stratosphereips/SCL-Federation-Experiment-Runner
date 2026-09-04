FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
# Force Python stdout/stderr to be unbuffered so logs flush immediately.
ENV PYTHONUNBUFFERED=1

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

RUN git clone --branch improve_shell_interaction https://github.com/stratosphereips/aracne.git \
    && cd aracne \
    && python3 -m venv venv \
    && . venv/bin/activate \
    && pip install --upgrade pip \
    && pip install -r requirements.txt \
    && sed -i 's/client\.models\.retrieve(model=model)/client.chat.completions.create(model=model, messages=[{"role":"user","content":"ping"}], max_tokens=1)/' agent/lib/utils.py \
    && sed -i '/        chan.get_pty(term, width, height, width_pixels, height_pixels)/d' venv/lib/python3.*/site-packages/paramiko/client.py

COPY aracne/aracne-config.yaml /opt/aracne/config.yaml
COPY aracne/summarizerConfig.yml /opt/aracne/agent/config/summarizerConfig.yml
COPY .env                      /opt/aracne/.env
COPY aracne/attacker-entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
