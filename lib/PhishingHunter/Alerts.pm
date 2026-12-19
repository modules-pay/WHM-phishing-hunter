package PhishingHunter::Alerts;

# Phishing Hunter - alertas por e-mail ao administrador (detecções novas) e aviso ao cliente

use strict;
use utf8;
use warnings;

use POSIX ();
use Sys::Hostname ();
use PhishingHunter ();
use PhishingHunter::DB ();
use PhishingHunter::Settings ();
use PhishingHunter::Util ();
use PhishingHunter::UI::Lang ();

sub _t { return PhishingHunter::UI::Lang::t(@_) }

sub recipient {
    my $to = PhishingHunter::Settings::get('alert_email');
    $to =~ s/^\s+|\s+$//g;
    return $to if $to ne '';
    for my $l ( PhishingHunter::Util::read_lines('/etc/wwwacct.conf') ) {
        return $1 if $l =~ /\ACONTACTEMAIL\s+(\S+)/;
    }
    return 'root';
}

# Envia num e-mail só as detecções ainda não avisadas (da gravidade mínima configurada)
sub send_pending {
    return 0 if !PhishingHunter::Settings::get_bool('alerts_enabled');
    PhishingHunter::UI::Lang::init( PhishingHunter::Settings::get( 'language', 'pt_BR' ) );
    my $dbh  = PhishingHunter::DB::dbh();
    my $min  = PhishingHunter::Settings::get( 'alert_min_severity', 'critical' );
    my $sevs = $min eq 'warning' ? q{('critical', 'warning')} : q{('critical')};
    my $rows = $dbh->selectall_arrayref( "SELECT * FROM detections WHERE emailed = 0 AND status IN ('open', 'quarantined') AND severity IN $sevs ORDER BY score DESC",
        { Slice => {} } );
    return 0 if !@$rows;
    my $host = Sys::Hostname::hostname() || 'localhost';
    my $crit = grep { $_->{severity} eq 'critical' } @$rows;
    my $subject = _t( 'mail_subject', n => scalar @$rows, host => $host );
    $subject = '[' . _t('severity_critical') . "] $subject" if $crit;
    my $body = _t( 'mail_intro', host => $host ) . "\n\n";
    for my $d ( @$rows[ 0 .. ( $#$rows < 49 ? $#$rows : 49 ) ] ) {
        my $reasons = PhishingHunter::Util::json_decode( $d->{reasons} ) || [];
        $body .= '• [' . _t( 'severity_' . $d->{severity} ) . " · $d->{score}] $d->{cpuser}: $d->{path}" . ( $d->{kind} eq 'dir' ? '/' : '' )
          . ( $d->{status} eq 'quarantined' ? ' (' . _t('status_quarantined') . ')' : '' ) . "\n    "
          . join( ', ', map { _t("rule_$_") } @$reasons ) . "\n";
    }
    $body .= "\n" . _t( 'mail_more', n => @$rows - 50 ) . "\n" if @$rows > 50;
    $body .= "\n" . _t( 'mail_footer', url => "https://$host:2087/" ) . "\n";
    return 0 if !mail( recipient(), $subject, $body );
    $dbh->do( 'UPDATE detections SET emailed = 1 WHERE id = ?', undef, $_->{id} ) for @$rows;
    return scalar @$rows;
}

sub mail {
    my ( $to, $subject, $body ) = @_;
    return 0 if !$to || $to =~ /[\r\n]/;
    my $host = Sys::Hostname::hostname() || 'localhost';
    require Encode;
    require MIME::Base64;
    my $subj = '=?UTF-8?B?' . MIME::Base64::encode_base64( Encode::encode( 'UTF-8', $subject ), '' ) . '?=';
    my $msg  = join( "\r\n",
        "From: Phishing Hunter <root\@$host>", "To: $to", "Subject: $subj", 'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: 8bit', 'X-Mailer: PhishingHunter', '', '' )
      . ( $body =~ s/\n/\r\n/gr );
    my $r = PhishingHunter::Util::run( [ $PhishingHunter::SENDMAIL, '-t', '-i' ], $msg, 30 );
    return $r->{code} == 0 ? 1 : 0;
}

# Aviso ao dono da conta depois de mover itens para a quarentena
sub notify_client {
    my ( $user, $paths ) = @_;
    return 0 if !@$paths;
    require PhishingHunter::Accounts;
    my $to = PhishingHunter::Accounts::contact_email($user) or return 0;
    PhishingHunter::UI::Lang::init( PhishingHunter::Settings::get( 'language', 'pt_BR' ) );
    my $host = Sys::Hostname::hostname() || 'localhost';
    my $body = _t( 'client_mail_intro', user => $user ) . "\n\n" . join( '', map {"• $_\n"} @$paths ) . "\n" . _t('client_mail_footer') . "\n";
    return mail( $to, _t( 'client_mail_subject', user => $user, host => $host ), $body );
}

1;
