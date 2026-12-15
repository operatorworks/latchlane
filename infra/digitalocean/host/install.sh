#!/bin/sh
# Owner-only entry point. The request is public policy and approval fingerprints.
set -eu
umask 077
if [ "$(id -u)" != 0 ] || [ "$#" != 1 ]; then
  printf '%s\n' 'installer_requires_owner_root_and_one_request' >&2
  exit 2
fi
exec /usr/bin/python3 -I "$(dirname -- "$0")/install-host.py" "$1"
