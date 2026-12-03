#!/bin/sh
# Run INSIDE the production app container, as its unprivileged user.
set -eu
umask 077
cd "$(dirname "$0")/../.."
export APP_ENV=prod APP_DEBUG=0
mkdir -p var
exec 9>var/security-audit.lock
flock -n 9 || { echo 'Audit already running.' >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/safe-audit.XXXXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
export COMPOSER_HOME="$work/composer"
export COMPOSER_CACHE_DIR="$work/cache"
report="$work/report.json"
audit_status=0
python3 tools/security/audit.py --production --report "$report" || audit_status=$?
# Never reuse a previous report. On generator failure send a fresh explicit error report.
if ! php -r '$r=json_decode((string)@file_get_contents($argv[1]),true); exit(is_array($r)&&($r["schema"]??null)===1&&($r["scope"]??null)==="production"&&is_array($r["checks"]??null)&&is_array($r["advisories"]??null)&&($r["checks"]["generator"]??null)==="PASS"?0:1);' "$report"; then
    echo 'Audit generator failed; sending fresh failure report.' >&2
    audit_status=1
    php -r '$r=["schema"=>1,"scope"=>"production","date"=>gmdate("c"),"checks"=>["generator"=>"ERROR"],"advisories"=>[]]; if(file_put_contents($argv[1],json_encode($r,JSON_THROW_ON_ERROR),LOCK_EX)===false)exit(1);' "$report"
fi
mail_status=0
php bin/console app:security:audit-mail "$report" --env=prod --no-debug --send --no-interaction || mail_status=$?
[ "$audit_status" -eq 0 ] && [ "$mail_status" -eq 0 ]
