FROM ubuntu:22.04

RUN apt-get update && \
    apt-get install -y --no-install-recommends openssh-server iptables sudo iputils-ping && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir /var/run/sshd

RUN useradd -m -s /bin/bash siemctl && \
    mkdir -p /home/siemctl/.ssh && \
    chmod 700 /home/siemctl/.ssh && \
    echo "siemctl ALL=(ALL) NOPASSWD: /usr/sbin/iptables" >> /etc/sudoers

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
