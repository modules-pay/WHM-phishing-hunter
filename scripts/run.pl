#!/usr/local/cpanel/3rdparty/bin/perl
# Phishing Hunter - tarefas manuais (chamado pelo comando "phishinghunter")
#
#   run.pl scan [CONTA...]        varre agora (todas as contas ou as informadas)
#   run.pl rescan [CONTA...]      relê todos os arquivos (ignora o cache)
#   run.pl list [critical|warning] detecções abertas
#   run.pl quarantine             itens na quarentena
#   run.pl quarantine-add ID      move a detecção ID para a quarentena
#   run.pl restore ID | purge ID
#   run.pl check ARQUIVO          analisa um arquivo e mostra a pontuação (não grava nada)

use strict;
use utf8;
use warnings;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use POSIX ();
use PhishingHunter ();
use PhishingHunter::DB ();
use PhishingHunter::Util ();
use PhishingHunter::Settings ();
use PhishingHunter::Jobs ();
use PhishingHunter::Quarantine ();
use PhishingHunter::Rules ();
use PhishingHunter::Scanner ();
use PhishingHunter::Accounts ();

binmode STDOUT, ':encoding(UTF-8)';
binmode STDERR, ':encoding(UTF-8)';
my ( $cmd, @args ) = @ARGV;
$cmd //= '';
my $dbh = PhishingHunter::DB::dbh();

if ( $cmd eq 'scan' || $cmd eq 'rescan' ) {
    POSIX::nice(19);
    system( 'ionice', '-c3', '-p', $$ ) if -x '/usr/bin/ionice';
    if ( $cmd eq 'rescan' ) {
        if (@args) { $dbh->do( 'UPDATE files SET size = -1 WHERE cpuser = ?', undef, $_ ) for @args; }
        else       { $dbh->do('UPDATE files SET size = -1'); }
    }
    PhishingHunter::Accounts::refresh() if !$dbh->selectrow_array('SELECT COUNT(*) FROM accounts');
    my $r = PhishingHunter::Jobs::scan(@args);
    if ( $r->{skipped} ) { print "Outra varredura está em andamento.\n"; exit 0; }
    printf "Contas: %d | Arquivos: %d (lidos: %d) | Suspeitos novos/alterados: %d | Kits: %d | Falhas: %d | %ds\n", @$r{qw(accounts files read flagged kits failed seconds)};
}
elsif ( $cmd eq 'list' ) {
    my $sev  = ( $args[0] // '' ) =~ /\A(critical|warning)\z/ ? $1 : undef;
    my $rows = $dbh->selectall_arrayref( q{SELECT * FROM detections WHERE status = 'open'} . ( $sev ? ' AND severity = ?' : '' ) . ' ORDER BY score DESC', { Slice => {} }, $sev // () );
    print "Nenhuma detecção aberta.\n" if !@$rows;
    for my $d (@$rows) {
        my $r = PhishingHunter::Util::json_decode( $d->{reasons} ) || [];
        printf "%-5d %-8s %3d  %-14s %s%s\n      %s\n", $d->{id}, $d->{severity}, $d->{score}, $d->{cpuser}, $d->{path}, ( $d->{kind} eq 'dir' ? '/' : '' ), join( ', ', @$r );
    }
}
elsif ( $cmd eq 'quarantine' ) {
    my $rows = $dbh->selectall_arrayref( q{SELECT * FROM quarantine WHERE status = 'quarantined' ORDER BY ts DESC}, { Slice => {} } );
    print "Quarentena vazia.\n" if !@$rows;
    printf "%-5d %-14s %s  %s%s\n", $_->{id}, $_->{cpuser}, PhishingHunter::Util::ymd( $_->{ts} ), $_->{orig_path}, ( $_->{kind} eq 'dir' ? '/' : '' ) for @$rows;
}
elsif ( $cmd eq 'quarantine-add' ) {
    my $d = $dbh->selectrow_hashref( q{SELECT * FROM detections WHERE id = ? AND status = 'open'}, undef, $args[0] // 0 ) or die "detecção não encontrada ou não está aberta\n";
    my $r = PhishingHunter::Quarantine::quarantine( $d->{cpuser}, $d->{path}, 'root (CLI)', $d->{id} );
    print $r->{ok} ? "Movido para a quarentena.\n" : "Erro: $r->{error}\n";
    exit( $r->{ok} ? 0 : 1 );
}
elsif ( $cmd eq 'restore' || $cmd eq 'purge' ) {
    die "uso: phishinghunter $cmd ID\n" if !$args[0] || $args[0] !~ /\A\d+\z/;
    my $r = $cmd eq 'restore' ? PhishingHunter::Quarantine::restore( $args[0], 'root (CLI)' ) : PhishingHunter::Quarantine::purge( $args[0], 'root (CLI)' );
    print $r->{ok} ? "Feito.\n" : "Erro: $r->{error}\n";
    exit( $r->{ok} ? 0 : 1 );
}
elsif ( $cmd eq 'check' ) {
    my $f = $args[0] or die "uso: phishinghunter check ARQUIVO\n";
    my @st = lstat $f or die "arquivo não encontrado\n";
    ( my $name = $f ) =~ s{\A.*/}{};
    my $content = PhishingHunter::Scanner::_read( $f, PhishingHunter::Settings::get_int( 'max_file_kb', 512 ) * 1024 ) // die "não foi possível ler (link ou não é arquivo comum)\n";
    my $res = PhishingHunter::Rules::analyze( { name => $name, rel => $f, content => $content, ctime => $st[10], now => time,
        new_days => PhishingHunter::Settings::get_int( 'new_file_days', 3 ), domains => [], brand_re => PhishingHunter::Rules::brand_regex( PhishingHunter::Settings::get('brands_extra') ) } );
    printf "Pontuação: %d (suspeito a partir de %d, crítico a partir de %d)\n", $res->{score}, PhishingHunter::Settings::get_int( 'score_suspicious', 30 ), PhishingHunter::Settings::get_int( 'score_critical', 60 );
    printf "  +%-3d %s\n", $PhishingHunter::Rules::WEIGHT{$_}, $_ for @{ $res->{reasons} };
    printf "  linha %d: %s\n", $_->{line}, $_->{text} for @{ $res->{snippets} };
}
else { die "comando desconhecido\n" }
exit 0;
