package PhishingHunter::Quarantine;

# Phishing Hunter - quarentena segura de arquivos e pastas de kit
#
#  - o caminho é relativo à home, sem "..", e cada pasta do caminho é aberta com lstat + chdir,
#    conferindo dispositivo/inode depois do chdir: um link simbólico trocado no meio do caminho
#    não leva a operação para fora da home;
#  - o item é movido (rename) para uma pasta do root na mesma partição (/home/.phishinghunter-quarantine,
#    0700) e fica sem permissões (0000): sai do ar na hora e não pode ser executado;
#  - pode ser restaurado (volta para o lugar com as permissões originais) até ser apagado de vez.

use strict;
use utf8;
use warnings;

use Fcntl qw(:mode);
use File::Path ();
use PhishingHunter ();
use PhishingHunter::DB ();
use PhishingHunter::Settings ();
use PhishingHunter::Util ();
use PhishingHunter::Accounts ();

sub valid_rel {
    my ($rel) = @_;
    return 0 if !defined $rel || $rel eq '' || length $rel > 4000;
    return 0 if $rel =~ m{\A/|\x00|(?:\A|/)\.\.?(?:/|\z)|//};
    return 1;
}

sub _enter_parent {
    my ( $home, $rel ) = @_;
    die "caminho inválido\n" if !valid_rel($rel);
    my @parts = split m{/}, $rel;
    my $base  = pop @parts;
    _chdir_checked($home);
    _chdir_checked($_) for @parts;
    return $base;
}

sub _chdir_checked {
    my ($d) = @_;
    my @l = lstat $d or die "pasta não encontrada: $d\n";
    die "não é uma pasta (ou é um link): $d\n" if !S_ISDIR( $l[2] );
    chdir $d or die "não foi possível entrar em $d\n";
    my @s = stat '.';
    die "a pasta mudou durante a operação: $d\n" if $s[0] != $l[0] || $s[1] != $l[1];
    return;
}

sub _root {
    my ($home) = @_;
    ( my $root = $home ) =~ s{/[^/]+\z}{};
    $root = '/' if $root eq '';
    return ( $ENV{PH_QUARANTINE_ROOT} || $root ) . "/$PhishingHunter::QUARANTINE_NAME";
}

sub _du {
    my ($p) = @_;
    my @st = lstat $p or return 0;
    my $t = ( $st[12] // 0 ) * 512;
    return $t if !S_ISDIR( $st[2] );
    opendir( my $dh, $p ) or return $t;
    my @n = grep { $_ ne '.' && $_ ne '..' } readdir $dh;
    closedir $dh;
    $t += _du("$p/$_") for @n;
    return $t;
}

# Move um arquivo ou uma pasta (de kit) para a quarentena
sub quarantine {
    my ( $user, $rel, $actor, $detection_id ) = @_;
    my ( $home, $uid ) = PhishingHunter::Accounts::home_of($user);
    return { ok => 0, error => 'conta não encontrada' } if !$home;
    my $qroot = _root($home);
    my $dbh   = PhishingHunter::DB::dbh();
    my $res   = eval {
        my ($roots) = PhishingHunter::Accounts::docroots( $user, $home );
        die "a pasta pública do site não pode ir inteira para a quarentena\n" if grep { $_ eq $rel } @$roots, 'public_html', 'www', 'mail', 'etc';
        die "só itens de dentro de uma pasta pública do site\n" if !grep { index( $rel, "$_/" ) == 0 } @$roots;

        if ( !-d "$qroot/$user" ) { File::Path::make_path( "$qroot/$user", { mode => 0700 } ); chmod 0700, $qroot; }
        my @q = lstat "$qroot/$user";
        die "quarentena inválida\n" if !S_ISDIR( $q[2] ) || ( $> == 0 && $q[4] != 0 );
        die "a quarentena fica em outra partição\n" if $q[0] != ( lstat $home )[0];

        my $base = _enter_parent( $home, $rel );
        my @st = lstat $base or die "arquivo não encontrado\n";
        die "só arquivos e pastas comuns vão para a quarentena\n" if !S_ISREG( $st[2] ) && !S_ISDIR( $st[2] );
        my $kind  = S_ISDIR( $st[2] ) ? 'dir' : 'file';
        my $bytes = _du($base);
        $dbh->do( q{INSERT INTO quarantine (cpuser, orig_path, qpath, kind, bytes, mode, ts, actor, detection_id, status) VALUES (?, ?, '', ?, ?, ?, ?, ?, ?, 'pending')},
            undef, $user, $rel, $kind, $bytes, S_IMODE( $st[2] ), time, $actor, $detection_id );
        my $id = $dbh->sqlite_last_insert_rowid;
        ( my $safe = $base ) =~ s/[^A-Za-z0-9._\-]/_/g;
        my $dest = "$qroot/$user/$id-" . substr( $safe, 0, 120 );
        if ( !rename( $base, $dest ) ) {
            my $e = $!;
            $dbh->do( 'DELETE FROM quarantine WHERE id = ?', undef, $id );
            die "não foi possível mover: $e\n";
        }
        chmod 0000, $dest;    # sem permissões: não roda nem é lido por ninguém além do root
        $dbh->do( q{UPDATE quarantine SET qpath = ?, status = 'quarantined' WHERE id = ?}, undef, $dest, $id );
        { ok => 1, id => $id, bytes => $bytes, kind => $kind };
    } || { ok => 0, error => $@ =~ s/\s+\z//r };
    chdir '/';
    if ( $res->{ok} ) {
        # tudo que estava dentro do item também sai da lista de detecções abertas
        $dbh->do( q{UPDATE detections SET status = 'quarantined' WHERE cpuser = ? AND status = 'open' AND (path = ? OR substr(path, 1, ?) = ?)},
            undef, $user, $rel, length($rel) + 1, "$rel/" );
        PhishingHunter::Util::audit( $actor, $user, 'quarantine', $rel );
    }
    return $res;
}

sub restore {
    my ( $id, $actor, $scope ) = @_;
    my $dbh = PhishingHunter::DB::dbh();
    my $q   = $dbh->selectrow_hashref( q{SELECT * FROM quarantine WHERE id = ? AND status = 'quarantined'}, undef, $id );
    return { ok => 0, error => 'item não está na quarentena' } if !$q;
    return { ok => 0, error => 'sem permissão' } if $scope && !grep { $_ eq $q->{cpuser} } @$scope;
    my ($home) = PhishingHunter::Accounts::home_of( $q->{cpuser} );
    return { ok => 0, error => 'conta não encontrada' } if !$home;
    my $ok = eval {
        my @qs = lstat $q->{qpath} or die "item da quarentena não encontrado\n";
        die "item inválido\n" if !S_ISREG( $qs[2] ) && !S_ISDIR( $qs[2] );
        my $base = _enter_parent( $home, $q->{orig_path} );
        die "já existe um item com esse nome no local original\n" if lstat $base;
        chmod( ( $q->{mode} // ( $q->{kind} eq 'dir' ? 0755 : 0644 ) ), $q->{qpath} );
        rename( $q->{qpath}, $base ) or die "não foi possível restaurar: $!\n";
        1;
    };
    chdir '/';
    return { ok => 0, error => $@ =~ s/\s+\z//r } if !$ok;
    $dbh->do( q{UPDATE quarantine SET status = 'restored', finished_at = ?, finished_by = ? WHERE id = ?}, undef, time, $actor, $id );
    # restaurar = falso positivo: a detecção passa a "ignorada" (e o arquivo, pelo hash, não volta a alertar)
    my $r = $q->{orig_path};
    my $dets = $dbh->selectall_arrayref( q{SELECT id, sha256, path FROM detections WHERE cpuser = ? AND status = 'quarantined' AND (path = ? OR substr(path, 1, ?) = ?)},
        { Slice => {} }, $q->{cpuser}, $r, length($r) + 1, "$r/" );
    for my $d (@$dets) {
        $dbh->do( q{UPDATE detections SET status = 'ignored' WHERE id = ?}, undef, $d->{id} );
        $dbh->do( 'INSERT OR IGNORE INTO ignored (sha256, path, cpuser, ts, actor) VALUES (?, ?, ?, ?, ?)', undef, $d->{sha256}, $d->{path}, $q->{cpuser}, time, $actor ) if $d->{sha256};
    }
    PhishingHunter::Util::audit( $actor, $q->{cpuser}, 'restore', $r );
    return { ok => 1, cpuser => $q->{cpuser} };
}

sub purge {
    my ( $id, $actor, $scope ) = @_;
    my $dbh = PhishingHunter::DB::dbh();
    my $q   = $dbh->selectrow_hashref( q{SELECT * FROM quarantine WHERE id = ? AND status = 'quarantined'}, undef, $id );
    return { ok => 0, error => 'item não está na quarentena' } if !$q;
    return { ok => 0, error => 'sem permissão' } if $scope && !grep { $_ eq $q->{cpuser} } @$scope;
    my $qroot = _root( ( PhishingHunter::Accounts::home_of( $q->{cpuser} ) )[0] // "/home/$q->{cpuser}" );
    if ( index( $q->{qpath}, "$qroot/" ) == 0 && lstat $q->{qpath} ) {
        if   ( -d _ ) { chmod 0700, $q->{qpath}; File::Path::remove_tree( $q->{qpath}, { safe => 0 } ); }
        else          { unlink $q->{qpath}; }
    }
    $dbh->do( q{UPDATE quarantine SET status = 'purged', finished_at = ?, finished_by = ? WHERE id = ?}, undef, time, $actor, $id );
    PhishingHunter::Util::audit( $actor, $q->{cpuser}, 'purge', $q->{orig_path} );
    return { ok => 1 };
}

sub purge_expired {
    my $days = PhishingHunter::Settings::get_int( 'quarantine_days', 30 );
    return 0 if $days <= 0;
    my $ids = PhishingHunter::DB::dbh()->selectcol_arrayref( q{SELECT id FROM quarantine WHERE status = 'quarantined' AND ts < ?}, undef, time - $days * 86400 );
    purge( $_, 'auto' ) for @$ids;
    return scalar @$ids;
}

# Ignorar: o arquivo (pelo conteúdo, sha256) não volta a ser apontado; pastas são ignoradas pelo caminho
sub ignore {
    my ( $id, $actor, $scope, $undo ) = @_;
    my $dbh = PhishingHunter::DB::dbh();
    my $d   = $dbh->selectrow_hashref( 'SELECT * FROM detections WHERE id = ?', undef, $id ) or return { ok => 0, error => 'detecção não encontrada' };
    return { ok => 0, error => 'sem permissão' } if $scope && !grep { $_ eq $d->{cpuser} } @$scope;
    if ($undo) {
        $dbh->do( q{UPDATE detections SET status = 'open' WHERE id = ?}, undef, $id );
        $dbh->do( 'DELETE FROM ignored WHERE sha256 = ?', undef, $d->{sha256} ) if $d->{sha256};
        $dbh->do( 'UPDATE files SET size = -1 WHERE cpuser = ? AND path = ?', undef, $d->{cpuser}, $d->{path} );    # força nova leitura
    }
    else {
        $dbh->do( q{UPDATE detections SET status = 'ignored' WHERE id = ?}, undef, $id );
        $dbh->do( 'INSERT OR IGNORE INTO ignored (sha256, path, cpuser, ts, actor) VALUES (?, ?, ?, ?, ?)', undef, $d->{sha256}, $d->{path}, $d->{cpuser}, time, $actor )
          if $d->{sha256};
    }
    PhishingHunter::Util::audit( $actor, $d->{cpuser}, $undo ? 'unignore' : 'ignore', $d->{path} );
    return { ok => 1, cpuser => $d->{cpuser} };
}

sub request_scan {
    my ( $user, $actor ) = @_;
    PhishingHunter::DB::dbh()->do( q{INSERT INTO scan_queue (cpuser, requested_at, requested_by) VALUES (?, ?, ?)
        ON CONFLICT(cpuser) DO UPDATE SET requested_at = excluded.requested_at, requested_by = excluded.requested_by}, undef, $user, time, $actor );
    return;
}

# Quarentena automática (opcional): arquivos com pontuação muito alta
sub auto_quarantine {
    return [] if !PhishingHunter::Settings::get_bool('auto_quarantine');
    my $min = PhishingHunter::Settings::get_int( 'auto_quarantine_score', 90 );
    my $dbh = PhishingHunter::DB::dbh();
    my $rows = $dbh->selectall_arrayref( q{SELECT id, cpuser, path FROM detections WHERE status = 'open' AND kind = 'file' AND score >= ?}, { Slice => {} }, $min );
    my @done;
    for my $d (@$rows) {
        my $r = quarantine( $d->{cpuser}, $d->{path}, 'auto', $d->{id} );
        push @done, $d if $r->{ok};
    }
    return \@done;
}

1;
