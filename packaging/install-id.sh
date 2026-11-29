#!/bin/sh
# Installs or upgrades Halite ID on this server. Run as root from an unpacked release:
#
#   sudo ./install-id.sh [--admin LOGIN --email EMAIL --name NAME] [--binary PATH] [--no-start]
#
#   --admin LOGIN  create the first admin and print their setup link (needs --email, --name)
#   --binary PATH  the halite-id binary to install (default: ./halite-id next to this script)
#   --no-start     install and enable, but don't start or restart the service
#
# Safe to run again: an upgrade replaces the binary and the units, keeps the configuration
# and data, and restarts the service.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
binary="$here/halite-id"
admin=""
email=""
name=""
start=1
user=halite-id
config=/etc/halite-id/config.toml

die() { printf 'install-id.sh: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

while [ $# -gt 0 ]; do
  case $1 in
    --admin) [ $# -ge 2 ] || die "--admin needs a login"; admin=$2; shift ;;
    --email) [ $# -ge 2 ] || die "--email needs an address"; email=$2; shift ;;
    --name) [ $# -ge 2 ] || die "--name needs a name"; name=$2; shift ;;
    --binary) [ $# -ge 2 ] || die "--binary needs a path"; binary=$2; shift ;;
    --no-start) start=0 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
  shift
done

[ "$(id -u)" = 0 ] || die "run as root (sudo ./install-id.sh ...)"
[ -x "$binary" ] || die "no executable halite-id binary at $binary"
if [ -n "$admin" ] && { [ -z "$email" ] || [ -z "$name" ]; }; then
  die "--admin needs --email and --name too"
fi
version=$("$binary" --version) || die "$binary doesn't run on this machine (wrong architecture?)"

if ! id -u "$user" >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /var/lib/halite-id --shell /usr/sbin/nologin "$user"
  say "created system user $user"
fi

install -m 0755 -o root -g root "$binary" /usr/local/bin/halite-id.new
mv -f /usr/local/bin/halite-id.new /usr/local/bin/halite-id
say "installed /usr/local/bin/halite-id ($version)"

# Data: owned by the service user (systemd's StateDirectory keeps it so).
install -d -m 0700 -o "$user" -g "$user" /var/lib/halite-id
chown "$user:$user" /var/lib/halite-id

# Configuration: root-owned, readable by the service's group, never overwritten.
install -d -m 0750 -o root -g "$user" /etc/halite-id
if [ ! -e "$config" ]; then
  install -m 0640 -o root -g "$user" "$here/config.example.toml" "$config"
  say "wrote $config from the example: set public_url before starting"
else
  say "kept the existing $config"
fi
chgrp -R "$user" /etc/halite-id
chmod -R g-w,o-rwx /etc/halite-id

for unit in halite-id.service halite-id-backup.service halite-id-backup.timer; do
  install -m 0644 -o root -g root "$here/$unit" "/etc/systemd/system/$unit.new"
  mv -f "/etc/systemd/system/$unit.new" "/etc/systemd/system/$unit"
done
say "installed the service and the daily backup timer (backups in /var/lib/halite-id/backups)"

as_service() { runuser -u "$user" -- /usr/local/bin/halite-id "$@"; }

if ! as_service check --config "$config"; then
  say "the configuration isn't usable yet (see above): fix $config, then run this script again"
  exit 0
fi
if grep -q 'halite-id.example.net' "$config"; then
  say "$config still has the example public_url: set it (it's the issuer in every token), then run this script again"
  exit 0
fi

# The first admin before the service starts: both would otherwise create the database and
# apply its migrations at the same moment, and SQLite migrations aren't locked between
# processes. (`user add` creates the database; the service then finds it up to date.)
if [ -n "$admin" ]; then
  as_service user add "$admin" --email "$email" --name "$name" --admin --config "$config"
fi

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable halite-id >/dev/null 2>&1
  systemctl enable --now halite-id-backup.timer >/dev/null 2>&1
  if [ "$start" = 1 ]; then
    if systemctl is-active --quiet halite-id; then systemctl restart halite-id; else systemctl start halite-id; fi
    say "halite-id is running: journalctl -u halite-id -f"
  fi
else
  say "systemd isn't running here: not enabling or starting the service"
fi
say ""
say "Admin commands run as the service user, e.g.:"
say "  sudo -u $user halite-id client add halite-cicd --name \"Halite CI/CD\" --redirect https://<cicd>/auth/callback --first-party --config $config"
say "Backups run daily into /var/lib/halite-id/backups; copy them off this server too, encrypted"
say "(each holds secret.key)."
