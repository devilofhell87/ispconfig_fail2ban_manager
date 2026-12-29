#!/bin/bash
# Creates dist/ispconfig_fail2ban_manager-<version>.tar.gz
set -eu
cd "$(dirname "$0")"
version="$(cat ispconfig_fail2ban_manager/version)"
grep -q "const VERSION = '$version';" ispconfig_fail2ban_manager/lib/fail2ban_net.inc.php || { echo "The version in fail2ban_net.inc.php is not $version." >&2; exit 1; }
php tests/net_test.php
mkdir -p dist
tar czf "dist/ispconfig_fail2ban_manager-$version.tar.gz" --owner=0 --group=0 --transform 's,^,ispconfig_fail2ban_manager/,' \
	README.md INSTALL.md CHANGELOG.md LICENSE install.sh setup.php build.sh tests ispconfig_fail2ban_manager
echo "dist/ispconfig_fail2ban_manager-$version.tar.gz"
