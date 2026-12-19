package PhishingHunter;

# Phishing Hunter - configuração central (caminhos e versão)
#
# Todos os caminhos podem ser trocados por variáveis de ambiente PH_* (usado nos testes).

use strict;
use utf8;
use warnings;

our $VERSION = '1.0.0';

our $HOME      = $ENV{PH_HOME}      || '/usr/local/phishinghunter';
our $DATA_DIR  = $ENV{PH_DATA_DIR}  || '/var/cpanel/phishinghunter';
our $OWNERS    = $ENV{PH_OWNERS}    || '/etc/trueuserowners';
our $RESELLERS = $ENV{PH_RESELLERS} || '/var/cpanel/resellers';
our $USERS_DIR = $ENV{PH_USERS_DIR} || '/var/cpanel/users';
our $USERDATA  = $ENV{PH_USERDATA}  || '/var/cpanel/userdata';
our $SENDMAIL  = $ENV{PH_SENDMAIL}  || '/usr/sbin/sendmail';
our $LOG_FILE  = $ENV{PH_LOG_FILE}  || '/var/log/phishinghunter.log';
our $WHMAPI    = $ENV{PH_WHMAPI}    || '/usr/local/cpanel/bin/whmapi1';

# Pasta da quarentena, criada na raiz de cada partição de contas (ex.: /home/.phishinghunter-quarantine)
our $QUARANTINE_NAME = '.phishinghunter-quarantine';

sub db_file   { return "$DATA_DIR/data.db" }
sub share_dir { return $ENV{PH_SHARE} || "$HOME/share" }

1;
