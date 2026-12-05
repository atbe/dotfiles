# A fleet machine for sim/run.sh: sshd, tmux, zsh, ss. The fake agy is copied in.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server tmux zsh iproute2 \
 && rm -rf /var/lib/apt/lists/* && useradd -m -s /bin/bash fleet && mkdir /run/sshd
CMD ["/usr/sbin/sshd", "-D", "-e"]
