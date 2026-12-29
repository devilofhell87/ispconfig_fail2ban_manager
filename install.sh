#!/bin/bash
# Installs or updates the extension on this server. Run it as root on the master and on every slave.
#   ./install.sh              install or update
#   ./install.sh --uninstall  remove
#   ./install.sh --versions   list the installed version of every server, changes nothing
set -eu

case "${1:-}" in
	""|--uninstall|--versions) ;;
	*) echo "Usage: $0 [--uninstall|--versions]" >&2; exit 1 ;;
esac
[ "$(id -u)" = 0 ] || { echo "Run this script as root." >&2; exit 1; }
if [ ! -f /usr/local/ispconfig/server/lib/classes/extension_installer.inc.php ]; then
	echo "ISPConfig with extension support (3.4 or newer) not found on this server." >&2
	exit 1
fi

here="$(cd "$(dirname "$0")" && pwd)"
[ -f /usr/local/ispconfig/server/lib/php.ini ] && export PHPRC=/usr/local/ispconfig/server/lib
cd /usr/local/ispconfig/server/cli
exec php -q -d disable_classes= -d disable_functions= -d open_basedir= "$here/setup.php" "${1:-}"
