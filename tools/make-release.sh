#!/bin/bash
# =============================================================================
#  Phishing Hunter - gera o pacote de distribuição dist/phishing-hunter.tgz
#  (uma pasta "phishing-hunter/" com tudo que o install.sh precisa)
#
#    bash tools/make-release.sh
#
#  O GitHub Actions roda este script sozinho quando você publica uma tag vX.Y.Z.
# =============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="$(cat VERSION)"
PMVER="$(perl -ne 'print $1 if /our \$VERSION = .([\d.]+)./' lib/PhishingHunter.pm)"
[ "$VERSION" = "$PMVER" ] || { echo "VERSION ($VERSION) diferente de lib/PhishingHunter.pm ($PMVER)"; exit 1; }

STAGE="$(mktemp -d)"
DEST="$STAGE/phishing-hunter"
mkdir -p "$DEST"
cp -a bin sbin lib share scripts whm systemd "$DEST/"
cp -a install.sh uninstall.sh VERSION README.md LICENSE CHANGELOG.md "$DEST/"
find "$DEST" -name '.DS_Store' -delete
chmod 0755 "$DEST/install.sh" "$DEST/uninstall.sh" "$DEST/bin/phishinghunter" "$DEST/sbin/phishinghunterd" \
    "$DEST/whm/index.cgi" "$DEST"/scripts/*.pl

mkdir -p dist
tar -czf dist/phishing-hunter.tgz -C "$STAGE" phishing-hunter
rm -rf "$STAGE"
( cd dist && sha256sum phishing-hunter.tgz > phishing-hunter.tgz.sha256 )
echo "dist/phishing-hunter.tgz ($VERSION) pronto."
