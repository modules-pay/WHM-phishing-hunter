package PhishingHunter::Jobs;

# Phishing Hunter - tarefas do serviço
#   scan  : varredura de todas as contas (incremental: só lê o que é novo ou mudou)
#   queue : varreduras pedidas pelo painel ("Verificar agora")
#   daily : quarentena vencida e limpeza do histórico

use strict;
use utf8;
use warnings;

use PhishingHunter ();
use PhishingHunter::DB ();
use PhishingHunter::Settings ();
use PhishingHunter::Util ();
use PhishingHunter::Accounts ();
use PhishingHunter::Scanner ();
use PhishingHunter::Quarantine ();
use PhishingHunter::Alerts ();

our $BUSY = 0;

sub scan_user {
    my ($user) = @_;
    my $r = eval { PhishingHunter::Scanner::scan_account($user) };
    if ( !$r ) {
        my $e = $@ || 'erro';
        PhishingHunter::Scanner::mark_error( $user, $e );
        PhishingHunter::Util::log_msg("varredura de $user falhou: $e");
        return { error => $e };
    }
    return $r;
}

sub _finish {
    my $auto = PhishingHunter::Quarantine::auto_quarantine();
    my $sent = PhishingHunter::Alerts::send_pending();
    return ( scalar @$auto, $sent );
}

sub scan {
    my (@users) = @_;
    my $lock = PhishingHunter::Util::lock('scan') or return { skipped => 1 };
    my $start = time;
    my $all   = !@users;
    if ($all) {
        PhishingHunter::Accounts::refresh();
        @users = @{ PhishingHunter::DB::dbh()->selectcol_arrayref('SELECT cpuser FROM accounts WHERE suspended = 0 ORDER BY cpuser') };
    }
    my %t = ( accounts => 0, failed => 0, files => 0, read => 0, flagged => 0, kits => 0 );
    for my $u (@users) {
        my $r = scan_user($u);
        if ( $r->{error} ) { $t{failed}++; next; }
        $t{accounts}++;
        $t{$_} += $r->{$_} for qw(files read flagged kits);
    }
    PhishingHunter::Settings::set( 'last_scan', time ) if $all;
    @t{qw(auto emailed)} = _finish();
    $t{seconds} = time - $start;
    return \%t;
}

sub process_queue {
    my $rows = PhishingHunter::DB::dbh()->selectcol_arrayref('SELECT cpuser FROM scan_queue ORDER BY requested_at LIMIT 5');
    return 0 if !@$rows;
    my $lock = PhishingHunter::Util::lock('scan') or return 0;
    my %k = map { $_ => 1 } @{ PhishingHunter::DB::dbh()->selectcol_arrayref('SELECT cpuser FROM accounts') };
    for my $u (@$rows) {
        if ( !$k{$u} ) { PhishingHunter::DB::dbh()->do( 'DELETE FROM scan_queue WHERE cpuser = ?', undef, $u ); next; }
        scan_user($u);
    }
    _finish();
    return scalar @$rows;
}

sub daily {
    my %r;
    $r{purged} = PhishingHunter::Quarantine::purge_expired();
    my $dbh = PhishingHunter::DB::dbh();
    $dbh->do( q{DELETE FROM detections WHERE status = 'gone' AND last_seen < ?}, undef, time - 90 * 86400 );
    $dbh->do( 'DELETE FROM actions_log WHERE ts < ?', undef, time - 365 * 86400 );
    $dbh->do( q{DELETE FROM quarantine WHERE status <> 'quarantined' AND finished_at < ?}, undef, time - 180 * 86400 );
    PhishingHunter::Settings::set( 'last_daily', time );
    return \%r;
}

1;
