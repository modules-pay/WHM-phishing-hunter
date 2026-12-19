#!/bin/bash
# =============================================================================
#  Phishing Hunter - instalador / atualizador para cPanel & WHM
#
#  Instalação (como root, no padrão do CSF):
#    cd /usr/src
#    rm -rf phishing-hunter phishing-hunter.tgz
#    wget https://github.com/modules-pay/WHM-phishing-hunter/releases/latest/download/phishing-hunter.tgz
#    tar -xzf phishing-hunter.tgz
#    cd phishing-hunter
#    sh install.sh
#
#  Rodar de novo atualiza a instalação e mantém o banco de dados e a quarentena.
# =============================================================================

if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

APP=/usr/local/phishinghunter
DATA=/var/cpanel/phishinghunter
PERL=/usr/local/cpanel/3rdparty/bin/perl
WHM_CGI=/usr/local/cpanel/whostmgr/docroot/cgi/phishinghunter
WHM_ICON=/usr/local/cpanel/whostmgr/docroot/addon_plugins/phishinghunter.png
WHM_TMPL=/usr/local/cpanel/whostmgr/docroot/templates/phishinghunter.tmpl
SERVICE=/etc/systemd/system/phishinghunter.service
LOGROTATE=/etc/logrotate.d/phishinghunter
CLI=/usr/local/sbin/phishinghunter

for arg in "$@"; do
    echo "Opção desconhecida: $arg" >&2
    exit 1
done

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '    \033[0;32m✓\033[0m %s\n' "$*"; }
warn() { printf '    \033[0;33m!\033[0m %s\n' "$*"; }
die()  { printf '\033[0;31mErro:\033[0m %s\n' "$*" >&2; exit 1; }

VERSION="$(cat "$SRC/VERSION" 2>/dev/null || echo '?')"
echo
echo "  Phishing Hunter $VERSION — instalação"
echo

say "Conferindo pré-requisitos"
[ "$(id -u)" -eq 0 ] || die "rode como root."
[ -x /usr/local/cpanel/cpanel ] || die "cPanel & WHM não encontrado neste servidor."
[ -f "$SRC/lib/PhishingHunter.pm" ] || die "rode o instalador de dentro da pasta extraída (cd phishing-hunter && sh install.sh)."
[ -x "$PERL" ] || die "Perl do cPanel não encontrado em $PERL."
"$PERL" -MDBI -MDBD::SQLite -MDigest::SHA -e 1 >/dev/null 2>&1 || die "o Perl do cPanel não tem DBI/DBD::SQLite. Rode /usr/local/cpanel/scripts/upcp e tente de novo."
ok "cPanel & WHM, Perl $("$PERL" -e 'printf "%vd", $^V') com DBD::SQLite"

UPGRADE=0
[ -f "$APP/VERSION" ] && UPGRADE=1 && ok "atualizando a versão $(cat "$APP/VERSION")"
if [ "$UPGRADE" -eq 1 ]; then
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet phishinghunter 2>/dev/null; then
        systemctl stop phishinghunter || true
    elif [ -x "$APP/bin/phishinghunter" ]; then
        "$APP/bin/phishinghunter" stop >/dev/null 2>&1 || true
    fi
fi

say "Copiando a aplicação para $APP"
mkdir -p "$APP"
rm -rf "${APP:?}/lib" "${APP:?}/share" "${APP:?}/scripts" "${APP:?}/sbin" "${APP:?}/bin"
cp -a "$SRC/lib" "$SRC/share" "$SRC/scripts" "$SRC/sbin" "$SRC/bin" "$APP/"
cp -a "$SRC/VERSION" "$SRC/uninstall.sh" "$APP/"
[ -f "$SRC/README.md" ] && cp -a "$SRC/README.md" "$APP/"
[ -f "$SRC/LICENSE" ] && cp -a "$SRC/LICENSE" "$APP/"
chown -R root:root "$APP"
find "$APP" -type d -exec chmod 0755 {} +
find "$APP" -type f -exec chmod 0644 {} +
chmod 0755 "$APP/sbin/phishinghunterd" "$APP/bin/phishinghunter" "$APP/uninstall.sh" "$APP"/scripts/*.pl
ln -sf "$APP/bin/phishinghunter" "$CLI"
mkdir -p "$DATA"
chmod 0700 "$DATA"
ok "aplicação e comando 'phishinghunter'"

say "Instalando o plugin no WHM"
mkdir -p "$WHM_CGI" "$(dirname "$WHM_ICON")" "$(dirname "$WHM_TMPL")"
install -o root -g root -m 0755 "$SRC/whm/index.cgi" "$WHM_CGI/index.cgi"
install -o root -g root -m 0644 "$SRC/whm/phishinghunter.png" "$WHM_ICON"
install -o root -g root -m 0644 "$SRC/whm/phishinghunter.tmpl" "$WHM_TMPL"
install -o root -g root -m 0644 "$SRC/whm/phishinghunter.conf" "$APP/phishinghunter.conf"
/usr/local/cpanel/bin/register_appconfig "$APP/phishinghunter.conf" >/dev/null
ok "WHM → Plugins → Phishing Hunter"

say "Preparando o banco de dados"
"$PERL" -I"$APP/lib" -MPhishingHunter::DB -MPhishingHunter::Accounts -e 'PhishingHunter::DB::dbh(); PhishingHunter::Accounts::refresh();' >/dev/null
chmod 0600 "$DATA/data.db"
ok "$DATA/data.db"

say "Configurando o serviço phishinghunter"
cat > "$LOGROTATE" <<'LR'
/var/log/phishinghunter.log {
    weekly
    rotate 8
    compress
    missingok
    notifempty
    copytruncate
}
LR
chmod 0644 "$LOGROTATE"

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    install -o root -g root -m 0644 "$SRC/systemd/phishinghunter.service" "$SERVICE"
    systemctl daemon-reload
    systemctl enable phishinghunter >/dev/null 2>&1
    systemctl restart phishinghunter
    sleep 2
    systemctl is-active --quiet phishinghunter && ok "systemd: phishinghunter ativo (inicia junto com o servidor)" \
        || warn "o serviço não subiu; veja: journalctl -u phishinghunter -n 50"
    rm -f /etc/cron.d/phishinghunter
else
    "$APP/bin/phishinghunter" start
    cat > /etc/cron.d/phishinghunter <<CR
# Phishing Hunter - inicia o serviço no boot e o mantém rodando (servidor sem systemd)
@reboot root $APP/bin/phishinghunter start >/dev/null 2>&1
*/5 * * * * root $APP/bin/phishinghunter start >/dev/null 2>&1
CR
    chmod 0644 /etc/cron.d/phishinghunter
    ok "serviço iniciado (sem systemd: vigiado pelo cron)"
fi

echo
say "Phishing Hunter $VERSION instalado."
if [ "$UPGRADE" -eq 0 ]; then
    echo "    A primeira varredura já começou (lê todos os arquivos dos sites, com prioridade baixa)."
    echo "    Acompanhe com: phishinghunter logs"
fi
echo "    WHM:     Plugins → Phishing Hunter"
echo "    Comando: phishinghunter status | list | logs | update"
echo "    Remover: sh $APP/uninstall.sh"
echo
