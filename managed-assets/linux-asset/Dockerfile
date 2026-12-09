FROM ubuntu:noble-20261120.1

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    sudo \
    ca-certificates \
    curl \
    rsyslog \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/sshd

# Create non-root maintenance and JumpServer broker accounts; disable root SSH login
RUN useradd -m -s /bin/bash jms-operator && \
    useradd -m -s /bin/bash nexora-ops && \
    echo "jms-operator:ChangeMeJumpAsset2026!" | chpasswd && \
    echo "nexora-ops:ChangeMeOpsAsset2026!" | chpasswd && \
    usermod -aG sudo nexora-ops && \
    sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin no/' /etc/ssh/sshd_config && \
    sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config && \
    echo "LogLevel VERBOSE" >> /etc/ssh/sshd_config

EXPOSE 22

CMD ["/usr/sbin/sshd", "-D", "-e"]
