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
#
# The database lives in the local PostgreSQL (install it first; Debian: apt install
# postgresql). For the default database_url the script creates the halite-id role and the
# halite_id database. An installation from before PostgreSQL (data in
# /var/lib/halite-id/halite.db) is moved across once, with the service stopped; the old
# file is kept as halite.db.pre-postgres.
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
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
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

# PostgreSQL, for the default database_url (peer authentication over the local socket: the
# system user is the role, no password). The audit log is kept out of Halite ID's own
# reach: halite_id_owner owns the database, its schema and the audit log, and Halite ID may
# only read and add entries there (halite-id db-setup-sql shows the SQL).
default_url="postgres:///halite_id?host=/run/postgresql"
db_url=$(sed -n 's/^database_url *= *"\(.*\)".*/\1/p' "$config" | tail -1)
protected=0
if [ "${db_url:-$default_url}" = "$default_url" ]; then
  { command -v psql >/dev/null 2>&1 && id -u postgres >/dev/null 2>&1; } \
    || die "PostgreSQL isn't installed: install it first (Debian: apt install postgresql), then run this script again"
  if [ -d /run/systemd/system ]; then systemctl start postgresql; fi
  as_superuser() { (cd / && runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -d postgres); }
  /usr/local/bin/halite-id db-setup-sql | as_superuser >/dev/null
  say "PostgreSQL: the halite-id and halite_id_owner roles and the halite_id database are ready"
  protected=1
else
  say "database_url is set in $config: using that database as configured (create it beforehand)"
fi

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

# Before PostgreSQL the data was in an SQLite file: move it across once, service stopped.
old_db=/var/lib/halite-id/halite.db
if [ -f "$old_db" ]; then
  if [ -d /run/systemd/system ] && systemctl is-active --quiet halite-id; then
    systemctl stop halite-id
    say "stopped halite-id to move its data"
  fi
  say "moving the data from $old_db (SQLite) into PostgreSQL..."
  as_service migrate-from-sqlite "$old_db" --config "$config" \
    || die "moving the data failed (see above); $old_db is unchanged. To go back, install the previous release again."
  # Keep the old file (with its WAL files, renamed alike so SQLite still pairs them).
  for suffix in "" -wal -shm; do
    if [ -e "$old_db$suffix" ]; then mv "$old_db$suffix" "$old_db.pre-postgres$suffix"; fi
  done
  say "moved; the old database is kept as $old_db.pre-postgres (delete it once all is well)"
fi

# Migrations before the service (re)starts, then the audit log goes to its owner. (After
# the SQLite move above: the move writes the audit log's id sequence.)
as_service migrate --config "$config"
if [ "$protected" = 1 ]; then
  /usr/local/bin/halite-id db-protect-sql | as_superuser >/dev/null
  say "PostgreSQL: the audit log belongs to halite_id_owner (Halite ID can only add entries)"
fi

# The first admin before the service starts, so their setup link is printed here.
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
say "  sudo -u $user halite-id client add halite-deploy --name \"Halite Deploy\" --redirect https://<halite-deploy>/auth/callback --first-party --config $config"
say "Restore a backup as root: sudo halite-id restore <backup dir> --config $config"
say "Backups run daily into /var/lib/halite-id/backups; copy them off this server too, encrypted"
say "(each holds secret.key)."
