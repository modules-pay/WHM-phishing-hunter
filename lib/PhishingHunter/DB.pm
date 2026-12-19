package PhishingHunter::DB;

# Phishing Hunter - banco SQLite (/var/cpanel/phishinghunter/data.db, 0600) e migrações

use strict;
use utf8;
use warnings;

use DBI ();
use PhishingHunter ();

use constant SCHEMA_VERSION => 2;

my $DBH;
my $PID = 0;

sub dbh {
    return $DBH if $DBH && $PID == $$;
    my $dir = $PhishingHunter::DATA_DIR;
    if ( !-d $dir ) { require File::Path; File::Path::make_path( $dir, { mode => 0700 } ); }
    my $file = PhishingHunter::db_file();
    my $new  = !-e $file;
    $DBH = DBI->connect( "dbi:SQLite:dbname=$file", '', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1, sqlite_unicode => 1 } );
    chmod 0600, $file if $new;
    $DBH->sqlite_busy_timeout(15000);
    $DBH->do('PRAGMA journal_mode = WAL');
    $DBH->do('PRAGMA synchronous = NORMAL');
    $PID = $$;
    migrate($DBH);
    return $DBH;
}

sub disconnect { if ($DBH) { $DBH->disconnect; undef $DBH; } return }

sub txn {
    my ($code) = @_;
    my $dbh = dbh();
    $dbh->begin_work;
    my $ok = eval { $code->($dbh); 1 };
    if ( !$ok ) { my $e = $@; eval { $dbh->rollback }; die $e; }
    $dbh->commit;
    return;
}

sub default_settings {
    return (
        language          => 'pt_BR',
        scan_interval_min => 30,       # varredura incremental (só arquivos novos ou alterados são lidos)
        max_file_kb       => 512,      # lê no máximo isso de cada arquivo
        score_suspicious  => 30,
        score_critical    => 60,
        new_file_days     => 3,        # arquivo criado há poucos dias soma pontos
        brands_extra      => '',
        exclude_users     => '',
        exclude_paths     => '',

        quarantine_days       => 30,
        auto_quarantine       => 0,
        auto_quarantine_score => 90,

        alerts_enabled      => 1,
        alert_email         => '',
        alert_min_severity  => 'critical',
    );
}

sub migrate {
    my ($dbh) = @_;
    $dbh->do('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)');
    my ($v) = $dbh->selectrow_array(q{SELECT value FROM settings WHERE key = 'schema_version'});
    $v ||= 0;
    return if $v >= SCHEMA_VERSION;
    $dbh->begin_work;
    my $ok = eval {
        if ( $v < 1 ) {
            $dbh->do($_) for (
                q{CREATE TABLE IF NOT EXISTS accounts (
                    cpuser TEXT PRIMARY KEY, owner TEXT, domain TEXT, email TEXT, home TEXT, uid INTEGER,
                    suspended INTEGER DEFAULT 0, updated_at INTEGER, scanned_at INTEGER, scan_seconds INTEGER,
                    scan_error TEXT, files INTEGER DEFAULT 0)},
                q{CREATE INDEX IF NOT EXISTS idx_accounts_owner ON accounts (owner)},
                # cache: um arquivo só é lido de novo quando tamanho, mtime, ctime ou inode mudam
                q{CREATE TABLE IF NOT EXISTS files (
                    cpuser TEXT, path TEXT, size INTEGER, mtime INTEGER, ctime INTEGER, ino INTEGER,
                    score INTEGER DEFAULT 0, tags TEXT, seen INTEGER, PRIMARY KEY (cpuser, path))},
                q{CREATE TABLE IF NOT EXISTS detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, cpuser TEXT NOT NULL, path TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'file',
                    score INTEGER, severity TEXT, reasons TEXT, snippets TEXT, sha256 TEXT, size INTEGER, mtime INTEGER, ctime INTEGER,
                    first_seen INTEGER, last_seen INTEGER, status TEXT NOT NULL DEFAULT 'open', emailed INTEGER DEFAULT 0,
                    UNIQUE (cpuser, path, kind))},
                q{CREATE INDEX IF NOT EXISTS idx_detections_status ON detections (status, severity)},
                q{CREATE TABLE IF NOT EXISTS ignored (sha256 TEXT PRIMARY KEY, path TEXT, cpuser TEXT, ts INTEGER, actor TEXT)},
                q{CREATE TABLE IF NOT EXISTS quarantine (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, cpuser TEXT, orig_path TEXT, qpath TEXT, kind TEXT DEFAULT 'file',
                    bytes INTEGER, mode INTEGER, ts INTEGER, actor TEXT, detection_id INTEGER, status TEXT NOT NULL DEFAULT 'quarantined',
                    finished_at INTEGER, finished_by TEXT)},
                q{CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine (status, ts)},
                q{CREATE TABLE IF NOT EXISTS actions_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, actor TEXT, cpuser TEXT, action TEXT, details TEXT)},
                q{CREATE INDEX IF NOT EXISTS idx_actions_user ON actions_log (cpuser, ts)},
                q{CREATE TABLE IF NOT EXISTS scan_queue (cpuser TEXT PRIMARY KEY, requested_at INTEGER, requested_by TEXT)},
            );
        }
        if ( $v >= 1 && $v < 2 ) {
            $dbh->do('UPDATE files SET size = -1');    # 1.0.1: regras revistas, relê todos os arquivos na próxima varredura
        }
        my %d = default_settings();
        my $s = $dbh->prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
        $s->execute( $_, $d{$_} ) for keys %d;
        $dbh->do( q{INSERT INTO settings (key, value) VALUES ('schema_version', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value}, undef, SCHEMA_VERSION );
        1;
    };
    if ( !$ok ) { my $e = $@; eval { $dbh->rollback }; die "migração do banco falhou: $e"; }
    $dbh->commit;
    return;
}

1;
