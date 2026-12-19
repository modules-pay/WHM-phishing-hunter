package PhishingHunter::Accounts;

# Phishing Hunter - contas cPanel (whmapi1 listaccts), pasta home e pastas públicas (document roots)

use strict;
use utf8;
use warnings;

use PhishingHunter ();
use PhishingHunter::DB ();
use PhishingHunter::Settings ();
use PhishingHunter::Util ();

# Pasta home, uid e gid de uma conta. Nos testes, PH_HOMES_ROOT aponta para uma pasta de contas falsas.
sub home_of {
    my ($user) = @_;
    return if !defined $user || $user !~ /\A[a-z0-9_.\-]{1,32}\z/i;
    if ( my $root = $ENV{PH_HOMES_ROOT} ) {
        my $h = "$root/$user";
        return -d $h ? ( $h, ( stat $h )[4], ( stat $h )[5] ) : ();
    }
    my @pw = getpwnam($user);
    return if !@pw || !$pw[7];
    return ( $pw[7], $pw[2], $pw[3] );
}

sub listaccts {
    my $r = PhishingHunter::Util::run( [ $PhishingHunter::WHMAPI, '--output=json', 'listaccts' ], undef, 120 );
    my $d = PhishingHunter::Util::json_decode( $r->{out} ) || {};
    return $d->{data}{acct} if ref $d->{data} eq 'HASH' && ref $d->{data}{acct} eq 'ARRAY';
    my @out;
    for my $l ( PhishingHunter::Util::read_lines($PhishingHunter::OWNERS) ) {
        next if $l =~ /\A\s*(?:#|\z)/;
        my ( $u, $o ) = map { s/^\s+|\s+$//gr } split /:/, $l, 2;
        push @out, { user => $u, owner => $o // 'root' } if defined $u && $u ne '';
    }
    return \@out;
}

sub excluded_users {
    return { map { $_ => 1 } grep { $_ ne '' } map { s/^\s+|\s+$//gr } split /[,\s]+/, PhishingHunter::Settings::get('exclude_users') };
}

sub refresh {
    my $list = listaccts();
    my $ex   = excluded_users();
    my @users;
    PhishingHunter::DB::txn( sub {
        my ($dbh) = @_;
        my $up = $dbh->prepare( q{INSERT INTO accounts (cpuser, owner, domain, email, home, uid, suspended, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cpuser) DO UPDATE SET owner = excluded.owner, domain = excluded.domain, email = excluded.email, home = excluded.home,
              uid = excluded.uid, suspended = excluded.suspended, updated_at = excluded.updated_at} );
        my %seen;
        for my $a (@$list) {
            my $u = $a->{user} // next;
            next if $ex->{$u} || $u eq 'nobody';
            my ( $home, $uid ) = home_of($u);
            next if !$home;
            $seen{$u} = 1;
            push @users, $u;
            my $email = $a->{email} // '';
            $email = '' if $email =~ /\A\*|unknown/i;
            $up->execute( $u, $a->{owner} // 'root', $a->{domain}, $email, $home, $uid, $a->{suspended} ? 1 : 0, time );
        }
        for my $u ( grep { !$seen{$_} } @{ $dbh->selectcol_arrayref('SELECT cpuser FROM accounts') } ) {
            $dbh->do( "DELETE FROM $_ WHERE cpuser = ?", undef, $u ) for qw(accounts files scan_queue);
            $dbh->do( q{UPDATE detections SET status = 'gone' WHERE cpuser = ? AND status = 'open'}, undef, $u );
        }
    } );
    PhishingHunter::Settings::set( 'accounts_refreshed', time );
    return \@users;
}

# Pastas públicas da conta (relativas à home) e domínios dela
sub docroots {
    my ( $user, $home ) = @_;
    my $dir = "$PhishingHunter::USERDATA/$user";
    my %roots = ( public_html => 1 );
    my %domains;
    if ( opendir( my $dh, $dir ) ) {
        for my $f ( readdir $dh ) {
            next if $f =~ /\A\.|\.cache\z|\.json\z|_SSL\z|\Acache\z/;
            if ( $f eq 'main' ) {
                for my $l ( PhishingHunter::Util::read_lines("$dir/$f") ) {
                    $domains{ lc $1 } = 1 if $l =~ /\A\s*(?:main_domain|-)\s*:?\s*([a-z0-9][a-z0-9.\-]+\.[a-z]{2,})\s*\z/i;
                }
                next;
            }
            $domains{ lc $f } = 1 if $f =~ /\A[a-z0-9.\-]+\.[a-z]{2,}\z/i;
            for my $l ( PhishingHunter::Util::read_lines("$dir/$f") ) {
                if ( $l =~ /\Adocumentroot:\s*['"]?([^'"\s]+)/ ) {
                    my $p = $1;
                    $roots{$1} = 1 if index( $p, "$home/" ) == 0 && substr( $p, length($home) + 1 ) =~ /\A(.+?)\/?\z/;
                }
            }
        }
        closedir $dh;
    }
    # pastas dentro de outras pastas públicas não precisam ser varridas duas vezes
    my @r = sort keys %roots;
    @r = grep { my $x = $_; !grep { $_ ne $x && index( "$x/", "$_/" ) == 0 } @r } @r;
    return ( \@r, [ sort keys %domains ] );
}

sub contact_email {
    my ($user) = @_;
    my ($e) = PhishingHunter::DB::dbh()->selectrow_array( 'SELECT email FROM accounts WHERE cpuser = ?', undef, $user );
    return $e if $e;
    ( my $safe = $user ) =~ s{[/\\]}{}g;
    for my $l ( PhishingHunter::Util::read_lines("$PhishingHunter::USERS_DIR/$safe") ) {
        return $1 if $l =~ /\ACONTACTEMAIL=(\S+@\S+)/;
    }
    return;
}

1;
