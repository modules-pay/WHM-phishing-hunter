package PhishingHunter::Stats;

# Phishing Hunter - consultas das telas (limitadas ao escopo: root vê tudo, revenda vê as suas contas)

use strict;
use utf8;
use warnings;

use PhishingHunter::DB ();
use PhishingHunter::Util ();

sub new {
    my ( $class, $scope ) = @_;
    return bless { scope => $scope, dbh => PhishingHunter::DB::dbh() }, $class;
}

sub _sw {
    my ( $self, $col ) = @_;
    my $s = $self->{scope};
    return ( '', () ) if !$s;
    return ( ' AND 1 = 0', () ) if !@$s;
    return ( " AND $col IN (" . join( ',', ('?') x @$s ) . ')', @$s );
}

sub totals {
    my ($self) = @_;
    my ( $w, @p ) = $self->_sw('cpuser');
    my %t;
    ( $t{accounts}, $t{files} ) = $self->{dbh}->selectrow_array( "SELECT COUNT(*), COALESCE(SUM(files), 0) FROM accounts WHERE 1 = 1$w", undef, @p );
    for my $r ( @{ $self->{dbh}->selectall_arrayref( "SELECT status, severity, COUNT(*) FROM detections WHERE 1 = 1$w GROUP BY status, severity", undef, @p ) } ) {
        $t{"$r->[0]_$r->[1]"} = $r->[2];
    }
    ( $t{quarantine}, $t{quarantine_bytes} ) = $self->{dbh}->selectrow_array( "SELECT COUNT(*), COALESCE(SUM(bytes), 0) FROM quarantine WHERE status = 'quarantined'$w", undef, @p );
    return \%t;
}

sub open_count {
    my ($self) = @_;
    my ( $w, @p ) = $self->_sw('cpuser');
    return ( $self->{dbh}->selectrow_array( "SELECT COUNT(*) FROM detections WHERE status = 'open' AND severity = 'critical'$w", undef, @p ) )[0];
}

sub detections {
    my ( $self, %o ) = @_;
    my ( $w, @p ) = $self->_sw('cpuser');
    my $sql = "SELECT * FROM detections WHERE status = ?$w";
    unshift @p, $o{status} || 'open';
    if ( $o{severity} ) { $sql .= ' AND severity = ?'; push @p, $o{severity}; }
    if ( $o{cpuser} )   { $sql .= ' AND cpuser = ?';   push @p, $o{cpuser}; }
    $sql .= ' ORDER BY ' . ( $o{status} && $o{status} ne 'open' ? 'last_seen DESC' : 'score DESC, first_seen DESC' ) . ' LIMIT ' . int( $o{limit} || 500 );
    my $rows = $self->{dbh}->selectall_arrayref( $sql, { Slice => {} }, @p );
    $_->{reasons_list} = PhishingHunter::Util::json_decode( $_->{reasons} ) || [] for @$rows;
    return $rows;
}

sub detection {
    my ( $self, $id ) = @_;
    my ( $w, @p ) = $self->_sw('cpuser');
    my $d = $self->{dbh}->selectrow_hashref( "SELECT * FROM detections WHERE id = ?$w", undef, $id, @p ) or return;
    $d->{reasons_list}  = PhishingHunter::Util::json_decode( $d->{reasons} )  || [];
    $d->{snippets_list} = PhishingHunter::Util::json_decode( $d->{snippets} ) || [];
    return $d;
}

sub accounts {
    my ( $self, %o ) = @_;
    my ( $w, @p ) = $self->_sw('a.cpuser');
    my $sql = "SELECT a.*,
        (SELECT COUNT(*) FROM detections d WHERE d.cpuser = a.cpuser AND d.status = 'open' AND d.severity = 'critical') AS crit,
        (SELECT COUNT(*) FROM detections d WHERE d.cpuser = a.cpuser AND d.status = 'open' AND d.severity = 'warning') AS warn,
        (SELECT COUNT(*) FROM quarantine q WHERE q.cpuser = a.cpuser AND q.status = 'quarantined') AS quar
        FROM accounts a WHERE 1 = 1$w";
    if ( defined $o{search} && $o{search} ne '' ) { $sql .= ' AND (a.cpuser LIKE ? OR a.domain LIKE ? OR a.owner LIKE ?)'; push @p, ("%$o{search}%") x 3; }
    return $self->{dbh}->selectall_arrayref( "$sql ORDER BY crit DESC, warn DESC, a.cpuser", { Slice => {} }, @p );
}

sub account {
    my ( $self, $user ) = @_;
    return $self->{dbh}->selectrow_hashref( 'SELECT * FROM accounts WHERE cpuser = ?', undef, $user );
}

sub quarantine {
    my ( $self, %o ) = @_;
    my ( $w, @p ) = $self->_sw('cpuser');
    my $sql = "SELECT * FROM quarantine WHERE status = 'quarantined'$w";
    if ( $o{cpuser} ) { $sql .= ' AND cpuser = ?'; push @p, $o{cpuser}; }
    return $self->{dbh}->selectall_arrayref( "$sql ORDER BY ts DESC", { Slice => {} }, @p );
}

# Detecções novas por dia (primeira vez vistas)
sub per_day {
    my ( $self, $days ) = @_;
    my ( $w, @p ) = $self->_sw('cpuser');
    my $from = time - ( $days - 1 ) * 86400;
    my %c;
    for my $r ( @{ $self->{dbh}->selectall_arrayref( "SELECT first_seen FROM detections WHERE first_seen >= ?$w", undef, $from - 86400, @p ) } ) {
        $c{ PhishingHunter::Util::ymd( $r->[0] ) }++;
    }
    return \%c;
}

sub actions {
    my ( $self, $limit, $user ) = @_;
    return PhishingHunter::Util::audit_recent( $self->{scope}, $limit, $user );
}

1;
