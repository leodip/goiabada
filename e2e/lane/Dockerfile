# A lane: a machine that stands in for the e2e VPS on this computer, built and run by e2e/lane.sh.
# It has what the VPS has for e2e/infra's scripts, which reach it over SSH as they reach the VPS: a
# Docker engine of its own, nginx, and an SSH server. Beside them, dnsmasq answers the lane's names
# with its own address for the containers its engine runs, as public DNS answers the VPS's names.
# Every container on the lane, and so every port it publishes, stays inside it.
ARG baseRegistry=docker.io/library
FROM ${baseRegistry}/docker:29-dind
RUN apk add --no-cache bash coreutils curl dnsmasq findutils grep iproute2 nginx openssh-server openssh-sftp-server \
    openssl sed tar tini
COPY entrypoint.sh /usr/local/bin/lane-entrypoint
COPY systemctl certbot /usr/local/bin/
COPY nginx.conf /etc/nginx/nginx.conf
COPY sshd_config /etc/ssh/sshd_config
COPY daemon.json /etc/docker/daemon.json
COPY servers.yml testapp.yml /etc/goiabada-e2e/
RUN chmod 755 /usr/local/bin/lane-entrypoint /usr/local/bin/systemctl /usr/local/bin/certbot \
 && mkdir -p /etc/nginx/conf.d /var/www/certbot /run/nginx /root/.ssh && chmod 700 /root/.ssh
ENV DOCKER_TLS_CERTDIR=
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/lane-entrypoint"]
