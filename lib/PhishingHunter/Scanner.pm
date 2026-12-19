package PhishingHunter::Scanner;

# Phishing Hunter - varredura das pastas públicas (document roots) de uma conta
#
#  - percorre só o que o site publica (public_html e pastas de domínios adicionais);
#  - não segue links simbólicos e não atravessa outras partições;
#  - só lê arquivos que podem fazer parte de um kit (php, html, js, txt, .htaccess) e só quando
#    eles são novos ou mudaram (tamanho, mtime, ctime ou inode); o resto vem do cache;
#  - depois procura pastas de kit: tela de login falsa + script que envia os dados, na mesma pasta.

use strict;
use utf8;
use warnings;

use Fcntl qw(:mode O_RDONLY O_NOFOLLOW O_NONBLOCK);
use Digest::SHA ();
use Encode ();
use PhishingHunter ();
use PhishingHunter::DB ();
use PhishingHunter::Settings ();
use PhishingHunter::Util ();
use PhishingHunter::Accounts ();
use PhishingHunter::Rules ();

use constant MAX_HASH_BYTES => 50 * 1024 * 1024;

sub _exclude_re {
    my @g = grep { $_ ne '' } map { s/^\s+|\s+$//gr } split /[\n,]+/, PhishingHunter::Settings::get('exclude_paths');
    return if !@g;
    my @re = map {
        my $x = quotemeta $_;
        $x =~ s/\\\*\\\*/.*/g;
        $x =~ s/\\\*/[^\/]*/g;
        $x =~ s/\\\?/[^\/]/g;
        "\\A$x(?:/|\\z)";
    } @g;
    my $alt = join '|', @re;
    return qr{$alt};
}

sub sha256_file {
    my ($path) = @_;
    sysopen( my $fh, $path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK ) or return;
    my @st = stat $fh;
    return if !S_ISREG( $st[2] ) || $st[7] > MAX_HASH_BYTES;
    my $d = Digest::SHA->new(256);
    $d->addfile($fh);
    return $d->hexdigest;
}

sub _read {
    my ( $path, $max ) = @_;
    sysopen( my $fh, $path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK ) or return;
    my @st = stat $fh;
    return if !S_ISREG( $st[2] );
    my $buf = '';
    sysread( $fh, $buf, $max );
    close $fh;
    my $txt = eval { Encode::decode( 'UTF-8', $buf, Encode::FB_DEFAULT ) } // $buf;
    return $txt;
}

sub scan_account {
    my ( $user, %opt ) = @_;
    my ( $home, $uid ) = PhishingHunter::Accounts::home_of($user);
    die "conta $user sem pasta home\n" if !$home;
    my @hs = lstat $home;
    die "home de $user inválida\n" if !@hs || !S_ISDIR( $hs[2] );
    my $dev   = $hs[0];
    my $now   = $opt{now} || time;
    my $start = time;
    my $dbh   = PhishingHunter::DB::dbh();

    my ( $roots, $domains ) = PhishingHunter::Accounts::docroots( $user, $home );
    my ($main) = $dbh->selectrow_array( 'SELECT domain FROM accounts WHERE cpuser = ?', undef, $user );
    push @$domains, lc $main if $main;
    my $brand_re = PhishingHunter::Rules::brand_regex( PhishingHunter::Settings::get('brands_extra') );
    my $max      = PhishingHunter::Settings::get_int( 'max_file_kb', 512 ) * 1024;
    my $new_days = PhishingHunter::Settings::get_int( 'new_file_days', 3 );
    my $susp     = PhishingHunter::Settings::get_int( 'score_suspicious', 30 );
    my $crit     = PhishingHunter::Settings::get_int( 'score_critical', 60 );
    my $exclude  = _exclude_re();
    my %ignored  = map { $_ => 1 } @{ $dbh->selectcol_arrayref('SELECT sha256 FROM ignored') };

    my %cache = map { $_->[0] => $_ } @{ $dbh->selectall_arrayref( 'SELECT path, size, mtime, ctime, ino, score, tags FROM files WHERE cpuser = ?', undef, $user ) };
    my ( @rows, %dirtags, @flag );
    my ( $files, $read ) = ( 0, 0 );

    for my $root (@$roots) {
        my @rs = lstat "$home/$root";
        next if !@rs || !S_ISDIR( $rs[2] ) || $rs[0] != $dev;
        my @stack = ( [ "$home/$root", $root, 0 ] );
        while ( my $it = pop @stack ) {
            my ( $abs, $rel, $depth ) = @$it;
            next if $depth > 40;
            opendir( my $dh, $abs ) or next;
            my @names = grep { $_ ne '.' && $_ ne '..' } readdir $dh;
            closedir $dh;
            for my $name (@names) {
                my $p = "$abs/$name";
                my $r = "$rel/$name";
                next if $exclude && $r =~ $exclude;
                my @st = lstat $p or next;
                if ( S_ISDIR( $st[2] ) ) {
                    push @stack, [ $p, $r, $depth + 1 ] if $st[0] == $dev && $name ne $PhishingHunter::QUARANTINE_NAME;
                    next;
                }
                next if !S_ISREG( $st[2] ) || !PhishingHunter::Rules::interesting($name);
                $files++;
                my $c = $cache{$r};
                my ( $score, $tags );
                if ( $c && $c->[1] == $st[7] && $c->[2] == $st[9] && $c->[3] == $st[10] && $c->[4] == $st[1] ) {
                    ( $score, $tags ) = ( $c->[5], $c->[6] );    # sem mudança: usa o resultado anterior
                }
                else {
                    my $content = _read( $p, $max );
                    next if !defined $content;
                    $read++;
                    my $res = PhishingHunter::Rules::analyze( {
                        name => $name, rel => $r, content => $content, ctime => $st[10], now => $now,
                        new_days => $new_days, domains => $domains, brand_re => $brand_re,
                    } );
                    $score = $res->{score};
                    $tags  = join ',', sort keys %{ $res->{tags} };
                    if ( $score >= $susp ) {
                        my $sha = sha256_file($p);
                        if ( $sha && $ignored{$sha} ) { $score = 0; $tags = ''; }
                        else { push @flag, { path => $r, res => $res, sha => $sha, size => $st[7], mtime => $st[9], ctime => $st[10] }; }
                    }
                }
                push @rows, [ $r, $st[7], $st[9], $st[10], $st[1], $score, $tags ];
                if ( $tags && $score > 0 ) {
                    ( my $dir = $r ) =~ s{/[^/]+\z}{};
                    $dirtags{$dir}{$_} = 1 for split /,/, $tags;
                    push @{ $dirtags{$dir}{_files} }, $r;
                }
            }
        }
    }

    # pastas de kit: tela de login + envio dos dados na mesma pasta (fora da raiz do site)
    my %root = map { $_ => 1 } @$roots;
    my @kits;
    for my $dir ( sort keys %dirtags ) {
        next if $root{$dir};
        my $t = $dirtags{$dir};
        my $strong_login = $t->{brand_title} || $t->{card_form} || $t->{bank_form};
        my $strong_exfil = $t->{tg_exfil} || $t->{discord_exfil} || $t->{results_file} || $t->{save_creds} || $t->{mail_creds};
        next if !( $strong_login && grep { $t->{$_} } @PhishingHunter::Rules::EXFIL_TAGS ) && !( $t->{password_form} && $strong_exfil );
        my @reasons = ( 'kit_dir', grep { $t->{$_} } ( @PhishingHunter::Rules::EXFIL_TAGS, @PhishingHunter::Rules::LOGIN_TAGS, 'antibot' ) );
        my $score = 70 + ( $t->{brand_title} ? 15 : 0 ) + ( $t->{antibot} ? 10 : 0 );
        push @kits, { path => $dir, score => $score, reasons => \@reasons, files => $t->{_files} };
    }

    _save( $user, $now, \@rows, \@flag, \@kits, $susp, $crit, $files, time - $start );
    return { files => $files, read => $read, flagged => scalar @flag, kits => scalar @kits, seconds => time - $start };
}

sub _save {
    my ( $user, $now, $rows, $flag, $kits, $susp, $crit, $files, $secs ) = @_;
    PhishingHunter::DB::txn( sub {
        my ($dbh) = @_;
        my $up = $dbh->prepare( q{INSERT INTO files (cpuser, path, size, mtime, ctime, ino, score, tags, seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cpuser, path) DO UPDATE SET size = excluded.size, mtime = excluded.mtime, ctime = excluded.ctime, ino = excluded.ino,
              score = excluded.score, tags = excluded.tags, seen = excluded.seen} );
        $up->execute( $user, @$_, $now ) for @$rows;
        $dbh->do( 'DELETE FROM files WHERE cpuser = ? AND seen < ?', undef, $user, $now );

        my $det = $dbh->prepare( q{INSERT INTO detections (cpuser, path, kind, score, severity, reasons, snippets, sha256, size, mtime, ctime, first_seen, last_seen, status, emailed)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 0)
            ON CONFLICT(cpuser, path, kind) DO UPDATE SET score = excluded.score, severity = excluded.severity, reasons = excluded.reasons,
              snippets = excluded.snippets, sha256 = excluded.sha256, size = excluded.size, mtime = excluded.mtime, ctime = excluded.ctime,
              last_seen = excluded.last_seen,
              status = CASE WHEN detections.status IN ('ignored', 'quarantined') THEN detections.status ELSE 'open' END,
              emailed = CASE WHEN detections.status IN ('gone', 'restored') THEN 0 ELSE detections.emailed END} );
        my $sev = sub { $_[0] >= $crit ? 'critical' : 'warning' };
        for my $f (@$flag) {
            $det->execute( $user, $f->{path}, 'file', $f->{res}{score}, $sev->( $f->{res}{score} ),
                PhishingHunter::Util::json_encode( $f->{res}{reasons} ), PhishingHunter::Util::json_encode( $f->{res}{snippets} ),
                $f->{sha}, $f->{size}, $f->{mtime}, $f->{ctime}, $now, $now );
        }
        for my $k (@$kits) {
            my @sn = map { { rule => 'file', line => 0, text => $_ } } @{ $k->{files} }[ 0 .. ( $#{ $k->{files} } < 9 ? $#{ $k->{files} } : 9 ) ];
            $det->execute( $user, $k->{path}, 'dir', $k->{score}, $sev->( $k->{score} ), PhishingHunter::Util::json_encode( $k->{reasons} ),
                PhishingHunter::Util::json_encode( \@sn ), undef, undef, undef, undef, $now, $now );
        }
        # arquivos que continuam lá mas sem mudança mantêm a detecção; o que sumiu ou ficou limpo sai da lista
        my %still = map { $_->[0] => 1 } grep { $_->[5] >= $susp } @$rows;
        my %kit   = map { $_->{path} => 1 } @$kits;
        for my $d ( @{ $dbh->selectall_arrayref( q{SELECT id, path, kind FROM detections WHERE cpuser = ? AND status = 'open'}, { Slice => {} }, $user ) } ) {
            my $alive = $d->{kind} eq 'dir' ? $kit{ $d->{path} } : $still{ $d->{path} };
            if ($alive) { $dbh->do( 'UPDATE detections SET last_seen = ? WHERE id = ?', undef, $now, $d->{id} ); }
            else        { $dbh->do( q{UPDATE detections SET status = 'gone' WHERE id = ?}, undef, $d->{id} ); }
        }
        $dbh->do( 'UPDATE accounts SET scanned_at = ?, scan_seconds = ?, scan_error = NULL, files = ? WHERE cpuser = ?', undef, $now, $secs, $files, $user );
        $dbh->do( 'DELETE FROM scan_queue WHERE cpuser = ? AND requested_at <= ?', undef, $user, $now );
    } );
    return;
}

sub mark_error {
    my ( $user, $err ) = @_;
    my $dbh = PhishingHunter::DB::dbh();
    $dbh->do( 'UPDATE accounts SET scan_error = ? WHERE cpuser = ?', undef, substr( $err, 0, 300 ), $user );
    $dbh->do( 'DELETE FROM scan_queue WHERE cpuser = ?', undef, $user );
    return;
}

1;
