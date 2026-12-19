#!/bin/bash
# =============================================================================
#  Phishing Hunter - desinstalador
#
#    sh /usr/local/phishinghunter/uninstall.sh           remove o plugin e MANTÉM o banco e a quarentena
#    sh /usr/local/phishinghunter/uninstall.sh --purge   remove também o banco, o log e a quarentena
# =============================================================================

if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi
set -uo pipefail

PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1
[ "$(id -u)" -eq 0 ] || { echo "Rode como root."; exit 1; }

echo "==> Parando o serviço"
if command -v systemctl >/dev/null 2>&1 && [ -f /etc/systemd/system/phishinghunter.service ]; then
    systemctl disable --now phishinghunter >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/phishinghunter.service
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
[ -x /usr/local/phishinghunter/bin/phishinghunter ] && /usr/local/phishinghunter/bin/phishinghunter stop >/dev/null 2>&1
rm -f /etc/cron.d/phishinghunter /etc/logrotate.d/phishinghunter /usr/local/sbin/phishinghunter

echo "==> Removendo o plugin do WHM"
/usr/local/cpanel/bin/unregister_appconfig phishinghunter >/dev/null 2>&1 || true
rm -rf /usr/local/cpanel/whostmgr/docroot/cgi/phishinghunter
rm -f /usr/local/cpanel/whostmgr/docroot/addon_plugins/phishinghunter.png /usr/local/cpanel/whostmgr/docroot/templates/phishinghunter.tmpl

echo "==> Removendo a aplicação"
rm -rf /usr/local/phishinghunter

QDIRS="$(ls -d /home*/.phishinghunter-quarantine /*/.phishinghunter-quarantine 2>/dev/null | sort -u)"
if [ "$PURGE" -eq 1 ]; then
    echo "==> Removendo o banco, o log e a quarentena"
    rm -rf /var/cpanel/phishinghunter /var/log/phishinghunter.log* /var/run/phishinghunterd.pid
    for q in $QDIRS; do
        case "$q" in */.phishinghunter-quarantine) rm -rf "$q" ;; esac
    done
else
    echo "    Banco mantido em /var/cpanel/phishinghunter (use --purge para apagar)."
    [ -n "$QDIRS" ] && echo "    Itens em quarentena mantidos em: $QDIRS (sem permissões, fora do ar)"
fi

echo
echo "Phishing Hunter removido."
