# Disposable public synthetic fixture: no host mounts, secrets, or privileged mode.
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server sudo openssl procps && rm -rf /var/lib/apt/lists/* && rm -f /etc/ssh/ssh_host_*
RUN useradd -m -s /bin/bash mcpfixture && mkdir -p /run/sshd /home/mcpfixture/.ssh && chown mcpfixture:mcpfixture /home/mcpfixture/.ssh && chmod 700 /home/mcpfixture/.ssh
RUN printf '%s\n' 'Port 22' 'ListenAddress 0.0.0.0' 'HostKey /etc/ssh/ssh_host_ed25519_key' 'PasswordAuthentication no' 'KbdInteractiveAuthentication no' 'PermitRootLogin no' 'PubkeyAuthentication yes' 'AuthenticationMethods publickey' 'AllowUsers mcpfixture' 'DisableForwarding yes' 'UsePAM no' > /etc/ssh/sshd_config
# Fresh synthetic account password and host key are generated only at runtime.
CMD ["/bin/sh","-ec","usermod -p \"$(openssl passwd -6 \"$(openssl rand -hex 32)\")\" mcpfixture; ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key; exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config"]
