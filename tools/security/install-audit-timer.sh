#!/bin/sh
# Run on the Docker host with root permissions, after successful manual test.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run as root.' >&2; exit 1; }
[ "$#" = 2 ] || { echo 'Usage: install-audit-timer.sh /absolute/project/path compose-service' >&2; exit 1; }
project=$(realpath "$1")
service=$2
case "$project" in *[!a-zA-Z0-9_./-]*|/) exit 1;; esac
case "$service" in ''|*[!a-zA-Z0-9_.-]*) exit 1;; esac
[ -f "$project/compose.server.yaml" ] && [ -f "$project/.env.server" ]
cd "$project"
docker=$(command -v docker)
case "$docker" in /*) ;; *) exit 1;; esac
"$docker" compose --env-file .env.server -f compose.server.yaml config --services | grep -Fxq "$service"
cat > /etc/systemd/system/datensis-safe-audit.service <<EOF
[Unit]
Description=Datensis Safe automated security audit
Requires=docker.service
After=docker.service
[Service]
Type=oneshot
WorkingDirectory=$project
ExecStart=$docker compose --env-file .env.server -f compose.server.yaml exec -T -u www-data $service sh tools/security/run-audit.sh
TimeoutStartSec=90min
EOF
cat > /etc/systemd/system/datensis-safe-audit.timer <<'EOF'
[Unit]
Description=Daily Datensis Safe security audit
[Timer]
OnCalendar=*-*-* 03:00:00 Europe/Paris
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
echo 'Timer installed but NOT enabled. Test service, then enable timer.'
