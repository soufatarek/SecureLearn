#!/bin/sh
# Drop-in replacement for the upstream /usr/local/bin/gosu (a Go binary that scanners flag for
# its bundled Go stdlib). Same CLI subset the official docker-entrypoint.sh uses:
#   gosu <user>[:<group>] <command> [args...]
# Implemented with setpriv from util-linux, which ships with Debian.
set -eu
[ "$#" -ge 2 ] || { echo "usage: gosu user[:group] command [args...]" >&2; exit 1; }
spec=$1; shift
user=${spec%%:*}
group=
case "$spec" in *:*) group=${spec#*:} ;; esac
home=$(/usr/bin/getent passwd "$user" | /usr/bin/cut -d: -f6) || home=/
HOME=${home:-/}; export HOME
if [ -n "$group" ]; then
  exec /usr/bin/setpriv --reuid="$user" --regid="$group" --clear-groups --inh-caps=-all -- "$@"
fi
exec /usr/bin/setpriv --reuid="$user" --regid="$(/usr/bin/id -g "$user")" --init-groups --inh-caps=-all -- "$@"
