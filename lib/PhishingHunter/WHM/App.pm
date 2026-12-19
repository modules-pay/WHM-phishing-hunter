package PhishingHunter::WHM::App;

# Phishing Hunter - aplicação do WHM (roteamento, ações e telas)
#
# Páginas (GET ?page=):  dashboard | detections | detection | accounts | quarantine | settings
# Ações (POST ?page=action, campo "do"):
#   detections (quarentena/ignorar) | restore | purge | scan | scan_all | settings_save

use strict;
use utf8;
use warnings;

use PhishingHunter ();
use PhishingHunter::DB ();
use PhishingHunter::Settings ();
use PhishingHunter::Util ();
use PhishingHunter::Stats ();
use PhishingHunter::Quarantine ();
use PhishingHunter::Alerts ();
use PhishingHunter::Rules ();
use PhishingHunter::UI::Lang ();
use PhishingHunter::UI::Html qw(e t num url size);
use PhishingHunter::WHM::Request ();
use PhishingHunter::WHM::Acl ();

use constant BASE => 'index.cgi';

sub new {
    my ( $class, $req ) = @_;
    return bless { req => $req || PhishingHunter::WHM::Request->new, page => 'dashboard' }, $class;
}

sub run {
    my ($self) = @_;
    my $req = $self->{req};
    my $ok  = eval {
        PhishingHunter::DB::dbh();
        $self->{acl} = PhishingHunter::WHM::Acl->new;
        $self->_init_lang;
        if ( !$self->{acl}->allowed ) {
            $self->send_page( $self->layout( t('access_denied'), '<div class="flash bad">' . e( t('access_denied_text') ) . '</div>', 0 ) );
            return 1;
        }
        $self->{stats} = PhishingHunter::Stats->new( $self->{acl}->scope );
        $self->{page}  = $req->q( 'page', 'dashboard' );
        if ( $self->{page} eq 'action' && $req->is_post ) { $self->handle_action; return 1; }
        my %pages = ( detections => 'page_detections', detection => 'page_detection', accounts => 'page_accounts',
            quarantine => 'page_quarantine', settings => 'page_settings' );
        my $m = $pages{ $self->{page} } || 'page_dashboard';
        $m = 'denied' if $self->{page} eq 'settings' && !$self->{acl}->root;
        $self->send_page( $self->layout( t('app_name'), $self->$m ) );
        1;
    };
    if ( !$ok ) {
        my $err = $@ || 'erro';
        $req->send( '<pre style="color:#a8282a">Phishing Hunter: ' . e($err) . '</pre>' );
    }
    return;
}

sub _init_lang {
    my ($self) = @_;
    my $req  = $self->{req};
    my $lang = $req->q('lang');
    if ( $lang ne '' && $PhishingHunter::UI::Lang::LANGS{$lang} ) { $req->set_cookie( 'ph_lang', $lang ); }
    else { $lang = $req->cookie('ph_lang') || PhishingHunter::Settings::get( 'language', 'pt_BR' ); }
    PhishingHunter::UI::Lang::init($lang);
    return;
}

sub denied { return '<div class="flash bad">' . e( t('access_denied_text') ) . '</div>' }

# ====================================================================== layout

sub layout {
    my ( $self, $title, $content, $nav ) = @_;
    $nav = 1 if !defined $nav;
    my $req = $self->{req};
    my $acl = $self->{acl};
    my @items = ( [ dashboard => 'nav_dashboard' ], [ detections => 'nav_detections' ], [ accounts => 'nav_accounts' ], [ quarantine => 'nav_quarantine' ] );
    push @items, [ settings => 'nav_settings' ] if $acl && $acl->root;
    my $current = $self->{page} eq 'detection' ? 'detections' : $self->{page};

    my $navhtml = '';
    if ($nav) {
        $navhtml = '<nav class="nav">';
        for my $it (@items) {
            my ( $p, $k ) = @$it;
            my $badge = '';
            if ( $p eq 'detections' ) { my $n = $self->{stats}->open_count; $badge = $n ? qq{ <span class="tag tag-bad">$n</span>} : ''; }
            $navhtml .= '<a href="' . BASE . "?page=$p\"" . ( $current eq $p ? ' class="on"' : '' ) . '>' . e( t($k) ) . "$badge</a>";
        }
        $navhtml .= '</nav>';
    }
    my $langs  = '';
    my $params = $req->get_params;
    for my $code (@PhishingHunter::UI::Lang::ORDER) {
        my %p = ( %$params, lang => $code );
        $langs .= '<a href="' . e( url( BASE, map { $_ => $p{$_} } sort keys %p ) ) . '"'
          . ( PhishingHunter::UI::Lang::code() eq $code ? ' class="on"' : '' ) . '>' . e( $PhishingHunter::UI::Lang::LANGS{$code} ) . '</a>';
    }
    my $flash = '';
    if ( ( my $m = $req->q('ok') ) ne '' ) { $flash .= '<div class="flash ok">✓ ' . e( t( $m, n => $req->q('n') ) ) . '</div>' if $m =~ /\A[a-z_]+\z/; }
    if ( ( my $m = $req->q('err') ) ne '' ) { $flash .= '<div class="flash bad">✕ ' . e( t('error') ) . ': ' . e($m) . '</div>'; }

    my $status = '';
    if ($nav) {
        my $last = PhishingHunter::Settings::get_int('last_scan');
        $status = '<small class="muted">' . e( t('last_scan') ) . ': ' . e( $last ? PhishingHunter::UI::Html::ago($last) : t('scan_running_first') ) . '</small>';
    }
    my $css = PhishingHunter::UI::Html::asset('app.css');
    my $js  = PhishingHunter::UI::Html::asset('app.js');
    ( my $lang = PhishingHunter::UI::Lang::code() ) =~ tr/_/-/;
    $self->{title} = $title;
    $self->{lang}  = $lang;
    return qq{<style>$css</style><div class="ph wrap" data-locale="} . PhishingHunter::UI::Html::locale() . '">'
      . '<div class="top"><div class="brand"><div class="logo" style="background:#c0392b"><svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">'
      . '<path d="M7 3v9a5 5 0 0 0 10 0" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round"/><path d="M7 3l-3 3M7 3l3 3" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round"/></svg></div>'
      . '<div><h1>' . e( t('app_name') ) . '</h1><small class="muted">' . e( t('app_tagline') ) . '</small></div></div>'
      . qq{<div class="row-actions">$status <span class="seg">$langs</span></div></div>}
      . $navhtml . $flash . $content
      . '<div class="footer">Phishing Hunter ' . e($PhishingHunter::VERSION) . ' · <a href="https://github.com/modules-pay/WHM-phishing-hunter" target="_blank" rel="noopener">GitHub</a></div>'
      . qq{</div><script>$js</script>};
}

sub send_page { my ( $self, $inner ) = @_; $self->{req}->send_whm( $self->{title} || t('app_name'), $inner, $self->{lang} || 'pt-BR' ); return }
sub csrf_field { my ($self) = @_; return '<input type="hidden" name="csrf" value="' . e( $self->{acl}->csrf ) . '">' }

sub action_form {
    my ( $self, $do, $fields, $label, $cls, $confirm ) = @_;
    my $h = '<form class="inline" method="post" action="' . BASE . '?page=action"' . ( $confirm ? ' data-confirm="' . e($confirm) . '"' : '' ) . '>'
      . $self->csrf_field . '<input type="hidden" name="do" value="' . e($do) . '">';
    $h .= '<input type="hidden" name="' . e($_) . '" value="' . e( $fields->{$_} ) . '">' for sort keys %$fields;
    return $h . '<button class="' . e( $cls || 'btn sm' ) . '">' . e($label) . '</button></form>';
}

sub account_link { my ( $self, $u ) = @_; return '<a href="' . e( url( BASE, page => 'detections', user => $u ) ) . '">' . e($u) . '</a>' }

sub _card {
    my ( $label, $value, $sub, $cls ) = @_;
    return '<div class="card' . ( $cls ? " $cls" : '' ) . '"><div class="k">' . e($label) . '</div><div class="v">' . $value . '</div>'
      . ( defined $sub ? '<div class="s">' . $sub . '</div>' : '' ) . '</div>';
}

sub sev_tag {
    my ( $sev, $score ) = @_;
    my $c = $sev eq 'critical' ? 'bad' : 'warn';
    return qq{<span class="tag tag-$c">} . ( $sev eq 'critical' ? '✕ ' : '⚠ ' ) . e( t("severity_$sev") ) . ( defined $score ? " · $score" : '' ) . '</span>';
}

sub reasons_html {
    my ($list) = @_;
    return join ' ', map { '<span class="tag tag-muted" title="' . e( t("rule_${_}_help") ) . '">' . e( t("rule_$_") ) . '</span>' } @$list;
}

# ====================================================================== painel

sub page_dashboard {
    my ($self) = @_;
    my $st = $self->{stats};
    my $t  = $st->totals;
    my $h  = '';
    $h .= '<div class="flash info">⏳ ' . e( t('first_scan_info') ) . '</div>' if !PhishingHunter::Settings::get_int('last_scan');
    my $crit = $t->{open_critical} // 0;
    my $warn = $t->{open_warning}  // 0;
    $h .= $crit ? '<div class="flash bad">✕ ' . e( t( 'banner_critical', n => $crit ) ) . ' <a href="' . BASE . '?page=detections&amp;severity=critical">' . e( t('see_now') ) . ' →</a></div>'
                : '<div class="flash ok">✓ ' . e( t('banner_clean') ) . '</div>';
    $h .= '<div class="cards">'
      . _card( t('card_accounts'), num( $t->{accounts} ) )
      . _card( t('card_files'), num( $t->{files} ), e( t('card_files_sub') ) )
      . _card( t('card_critical'), num($crit), undef, $crit ? 'on' : '' )
      . _card( t('card_warning'), num($warn) )
      . _card( t('card_quarantine'), num( $t->{quarantine} ), e( size( $t->{quarantine_bytes} ) ) )
      . '</div>';

    my $open = $st->detections( limit => 10 );
    $h .= '<div class="panel"><div class="top" style="margin-bottom:8px"><h2 style="margin:0">' . e( t('latest_detections') ) . '</h2>'
      . '<a class="btn sm" href="' . BASE . '?page=detections">' . e( t('see_all') ) . '</a></div>' . $self->detections_table( $open, 1, 0 ) . '</div>';

    my $pd = $st->per_day(30);
    my @series;
    for my $i ( reverse 0 .. 29 ) {
        my $d = PhishingHunter::Util::ymd( time - $i * 86400 );
        my ( undef, $m, $dd ) = split /-/, $d;
        push @series, { label => PhishingHunter::UI::Lang::code() eq 'en' ? "$m/$dd" : "$dd/$m", value => $pd->{$d} // 0 };
    }
    my $acts = $st->actions(10);
    $h .= '<div class="grid2"><div class="panel"><h2>' . e( t('per_day') ) . '</h2>' . PhishingHunter::UI::Html::chart_columns( \@series, t('per_day'), 'num' ) . '</div>'
      . '<div class="panel"><h2>' . e( t('activity') ) . '</h2>' . $self->audit_table($acts) . '</div></div>';
    return $h;
}

sub audit_table {
    my ( $self, $rows ) = @_;
    return PhishingHunter::UI::Html::empty( t('no_activity') ) if !@$rows;
    my $h = '<table class="t"><thead><tr><th>' . e( t('col_date') ) . '</th><th>' . e( t('col_actor') ) . '</th><th>' . e( t('col_action') ) . '</th><th>'
      . e( t('col_path') ) . '</th></tr></thead><tbody>';
    $h .= '<tr><td>' . e( PhishingHunter::UI::Html::datetime( $_->{ts} ) ) . '</td><td>' . e( $_->{actor} ) . '</td><td>' . e( t( 'action_' . $_->{action} ) ) . '</td>'
      . '<td class="mono">' . e( ( $_->{cpuser} ? "$_->{cpuser}: " : '' ) . ( $_->{details} // '' ) ) . '</td></tr>' for @$rows;
    return $h . '</tbody></table>';
}

# ====================================================================== detecções

sub detections_table {
    my ( $self, $rows, $show_user, $bulk ) = @_;
    return PhishingHunter::UI::Html::empty( t('no_detections') ) if !@$rows;
    my $h = '<div class="scroll"><table class="t"><thead><tr>' . ( $bulk ? '<th><input type="checkbox" data-checkall="ids" aria-label="' . e( t('select_all') ) . '"></th>' : '' )
      . '<th data-sort>' . e( t('col_severity') ) . '</th>' . ( $show_user ? '<th data-sort>' . e( t('col_account') ) . '</th>' : '' )
      . '<th data-sort>' . e( t('col_path') ) . '</th><th>' . e( t('col_reasons') ) . '</th><th data-sort>' . e( t('col_first_seen') ) . '</th><th></th></tr></thead><tbody>';
    for my $d (@$rows) {
        $h .= '<tr>' . ( $bulk ? '<td>' . ( $d->{status} eq 'open' ? qq{<input type="checkbox" name="ids" value="$d->{id}">} : '' ) . '</td>' : '' )
          . qq{<td data-v="$d->{score}">} . sev_tag( $d->{severity}, $d->{score} ) . '</td>'
          . ( $show_user ? '<td>' . $self->account_link( $d->{cpuser} ) . '</td>' : '' )
          . '<td class="mono">' . ( $d->{kind} eq 'dir' ? '📁 ' : '' ) . e( $d->{path} ) . ( $d->{kind} eq 'dir' ? '/' : '' ) . '</td>'
          . '<td>' . reasons_html( $d->{reasons_list} ) . '</td>'
          . qq{<td data-v="$d->{first_seen}">} . e( PhishingHunter::UI::Html::datetime( $d->{first_seen} ) ) . '</td>'
          . '<td><a class="btn sm" href="' . e( url( BASE, page => 'detection', id => $d->{id} ) ) . '">' . e( t('btn_details') ) . '</a></td></tr>';
    }
    return $h . '</tbody></table></div>';
}

sub page_detections {
    my ($self) = @_;
    my $req    = $self->{req};
    my $status = $req->q('status') =~ /\A(open|quarantined|ignored|gone)\z/ ? $1 : 'open';
    my $sev    = $req->q('severity') =~ /\A(critical|warning)\z/ ? $1 : '';
    my $user   = $req->q('user');
    $user = '' if $user ne '' && !$self->{acl}->can($user);

    my $h = '<div class="filters"><span class="seg">';
    for my $s (qw(open quarantined ignored gone)) {
        $h .= '<a href="' . e( url( BASE, page => 'detections', status => $s, severity => $sev, user => $user ) ) . '"' . ( $status eq $s ? ' class="on"' : '' ) . '>' . e( t("status_$s") ) . '</a>';
    }
    $h .= '</span><span class="seg">';
    for my $s ( '', 'critical', 'warning' ) {
        $h .= '<a href="' . e( url( BASE, page => 'detections', status => $status, severity => $s, user => $user ) ) . '"' . ( $sev eq $s ? ' class="on"' : '' ) . '>'
          . e( $s eq '' ? t('all') : t("severity_$s") ) . '</a>';
    }
    $h .= '</span>';
    if ( $user ne '' ) {
        my $q = PhishingHunter::DB::dbh()->selectrow_array( 'SELECT 1 FROM scan_queue WHERE cpuser = ?', undef, $user );
        $h .= '<span class="tag tag-muted">' . e( t('col_account') ) . ': ' . e($user) . ' <a href="' . e( url( BASE, page => 'detections', status => $status ) ) . '">✕</a></span>'
          . ( $q ? '<span class="tag tag-muted">⏳ ' . e( t('scan_queued') ) . '</span>' : $self->action_form( 'scan', { user => $user }, t('btn_scan_now'), 'btn sm primary' ) );
    }
    $h .= '</div>';

    my $rows = $self->{stats}->detections( status => $status, severity => $sev || undef, cpuser => $user || undef );
    $h .= '<div class="panel"><p class="muted" style="margin-top:0"><small>' . e( t("help_status_$status") ) . '</small></p>';
    if ( $status eq 'open' && @$rows ) {
        $h .= '<form method="post" action="' . BASE . '?page=action">' . $self->csrf_field . '<input type="hidden" name="do" value="detections">'
          . '<input type="hidden" name="back_user" value="' . e($user) . '">' . $self->detections_table( $rows, 1, 1 )
          . '<div class="bulk"><button class="btn danger" name="op" value="quarantine" data-confirm="' . e( t('confirm_quarantine_bulk') ) . '">' . e( t('btn_quarantine_selected') ) . '</button>'
          . '<label><input type="checkbox" name="notify" value="1"> ' . e( t('notify_client') ) . '</label></div></form>';
    }
    else { $h .= $self->detections_table( $rows, 1, 0 ); }
    return $h . '</div>';
}

sub page_detection {
    my ($self) = @_;
    my $d = $self->{stats}->detection( $self->{req}->q('id') ) or return $self->denied;
    my $h = '<p><a href="' . e( url( BASE, page => 'detections', status => $d->{status} ) ) . '">← ' . e( t('nav_detections') ) . '</a></p>';
    $h .= '<div class="panel"><div class="top" style="margin-bottom:8px"><div><h2 style="margin:0" class="mono">' . ( $d->{kind} eq 'dir' ? '📁 ' : '' ) . e( $d->{path} )
      . ( $d->{kind} eq 'dir' ? '/' : '' ) . '</h2><small class="muted">' . e( t('col_account') ) . ': ' . e( $d->{cpuser} ) . ' · ' . e( t("status_$d->{status}") ) . '</small></div>'
      . sev_tag( $d->{severity}, $d->{score} ) . '</div><dl class="kv">';
    $h .= '<dt>' . e( t('col_first_seen') ) . '</dt><dd>' . e( PhishingHunter::UI::Html::datetime( $d->{first_seen} ) ) . '</dd>'
      . '<dt>' . e( t('col_last_seen') ) . '</dt><dd>' . e( PhishingHunter::UI::Html::datetime( $d->{last_seen} ) ) . '</dd>';
    if ( $d->{kind} eq 'file' ) {
        $h .= '<dt>' . e( t('col_size') ) . '</dt><dd>' . e( size( $d->{size} ) ) . '</dd>'
          . '<dt>' . e( t('col_modified') ) . '</dt><dd>' . e( PhishingHunter::UI::Html::datetime( $d->{mtime} ) ) . '</dd>'
          . '<dt>' . e( t('col_created') ) . '</dt><dd>' . e( PhishingHunter::UI::Html::datetime( $d->{ctime} ) ) . '</dd>'
          . '<dt>SHA-256</dt><dd class="mono">' . e( $d->{sha256} // '—' ) . '</dd>';
    }
    $h .= '</dl></div>';

    $h .= '<div class="panel"><h2>' . e( t('why_flagged') ) . '</h2><table class="t"><tbody>';
    for my $r ( @{ $d->{reasons_list} } ) {
        my $w = $r eq 'kit_dir' ? '' : ( $PhishingHunter::Rules::WEIGHT{$r} ? "+$PhishingHunter::Rules::WEIGHT{$r}" : '' );
        $h .= '<tr><td style="width:240px"><strong>' . e( t("rule_$r") ) . '</strong></td><td class="n" style="width:50px">' . e($w) . '</td><td>' . e( t("rule_${r}_help") ) . '</td></tr>';
    }
    $h .= '</tbody></table></div>';

    if ( @{ $d->{snippets_list} } ) {
        $h .= '<div class="panel"><h2>' . e( $d->{kind} eq 'dir' ? t('kit_files') : t('snippets') ) . '</h2><div class="scroll"><table class="t"><tbody>';
        for my $s ( @{ $d->{snippets_list} } ) {
            if ( $s->{rule} eq 'file' ) { $h .= '<tr><td class="mono">' . e( $s->{text} ) . '</td></tr>'; next; }
            $h .= '<tr><td style="width:200px"><small>' . e( t("rule_$s->{rule}") ) . '</small></td><td class="n" style="width:60px"><small>' . e( t( 'line_n', n => $s->{line} ) ) . '</small></td>'
              . '<td><code>' . e( $s->{text} ) . '</code></td></tr>';
        }
        $h .= '</tbody></table></div><p class="muted" style="margin:8px 0 0"><small>' . e( t('snippets_help') ) . '</small></p></div>';
    }

    $h .= '<div class="panel row-actions">';
    if ( $d->{status} eq 'open' ) {
        $h .= '<form method="post" action="' . BASE . '?page=action" class="row-actions" data-confirm="' . e( t( 'confirm_quarantine', path => $d->{path} ) ) . '">'
          . $self->csrf_field . '<input type="hidden" name="do" value="detections"><input type="hidden" name="op" value="quarantine">'
          . qq{<input type="hidden" name="ids" value="$d->{id}"><button class="btn danger">} . e( t('btn_quarantine') ) . '</button>'
          . '<label><input type="checkbox" name="notify" value="1"> ' . e( t('notify_client') ) . '</label></form>'
          . $self->action_form( 'detections', { op => 'ignore', ids => $d->{id} }, t('btn_ignore'), 'btn', t('confirm_ignore') );
    }
    elsif ( $d->{status} eq 'ignored' ) {
        $h .= $self->action_form( 'detections', { op => 'unignore', ids => $d->{id} }, t('btn_unignore'), 'btn' );
    }
    elsif ( $d->{status} eq 'quarantined' ) {
        $h .= '<a class="btn" href="' . BASE . '?page=quarantine">' . e( t('nav_quarantine') ) . ' →</a>';
    }
    return $h . '</div>';
}

# ====================================================================== contas

sub page_accounts {
    my ($self) = @_;
    my $q    = $self->{req}->q('q');
    my $rows = $self->{stats}->accounts( search => $q );
    my $h = '<div class="filters"><form method="get" action="' . BASE . '" class="row-actions"><input type="hidden" name="page" value="accounts">'
      . '<input type="text" name="q" value="' . e($q) . '" placeholder="' . e( t('search_placeholder') ) . '" style="min-width:260px"><button class="btn">' . e( t('btn_search') ) . '</button></form></div>';
    $h .= '<div class="panel"><div class="scroll"><table class="t"><thead><tr>'
      . join( '', map { '<th data-sort' . ( $_->[1] ? ' class="n"' : '' ) . '>' . e( t( $_->[0] ) ) . '</th>' }
        ( [ 'col_account', 0 ], [ 'col_domain', 0 ], [ 'col_owner', 0 ], [ 'col_critical', 1 ], [ 'col_warning', 1 ], [ 'col_quarantined', 1 ], [ 'col_files', 1 ], [ 'col_scanned', 0 ] ) )
      . '<th></th></tr></thead><tbody>';
    for my $a (@$rows) {
        $h .= '<tr><td>' . $self->account_link( $a->{cpuser} ) . ( $a->{suspended} ? ' <span class="tag tag-muted">' . e( t('suspended') ) . '</span>' : '' ) . '</td>'
          . '<td>' . e( $a->{domain} ) . '</td><td>' . e( $a->{owner} ) . '</td>'
          . qq{<td class="n" data-v="$a->{crit}">} . ( $a->{crit} ? '<span class="tag tag-bad">' . num( $a->{crit} ) . '</span>' : '—' ) . '</td>'
          . qq{<td class="n" data-v="$a->{warn}">} . ( $a->{warn} ? '<span class="tag tag-warn">' . num( $a->{warn} ) . '</span>' : '—' ) . '</td>'
          . qq{<td class="n" data-v="$a->{quar}">} . ( $a->{quar} ? num( $a->{quar} ) : '—' ) . '</td>'
          . qq{<td class="n" data-v="} . ( $a->{files} // 0 ) . '">' . num( $a->{files} ) . '</td>'
          . '<td data-v="' . ( $a->{scanned_at} // 0 ) . '">' . ( $a->{scan_error} ? '<span class="tag tag-bad" title="' . e( $a->{scan_error} ) . '">' . e( t('scan_failed') ) . '</span>'
            : '<small class="muted">' . e( PhishingHunter::UI::Html::ago( $a->{scanned_at} ) ) . '</small>' ) . '</td>'
          . '<td>' . $self->action_form( 'scan', { user => $a->{cpuser}, back => 'accounts' }, t('btn_scan_now') ) . '</td></tr>';
    }
    return $h . '</tbody></table></div>' . ( @$rows ? '' : PhishingHunter::UI::Html::empty( t('no_accounts') ) ) . '</div>';
}

# ====================================================================== quarentena

sub page_quarantine {
    my ($self) = @_;
    my $rows = $self->{stats}->quarantine;
    my $days = PhishingHunter::Settings::get_int( 'quarantine_days', 30 );
    my $h = '<div class="panel"><h2>' . e( t('nav_quarantine') ) . ' <small class="muted">(' . num( scalar @$rows ) . ')</small></h2>'
      . '<p class="muted"><small>' . e( t( 'quarantine_help', days => $days ) ) . '</small></p>';
    return $h . PhishingHunter::UI::Html::empty( t('quarantine_empty') ) . '</div>' if !@$rows;
    $h .= '<div class="scroll"><table class="t"><thead><tr><th data-sort>' . e( t('col_account') ) . '</th><th data-sort>' . e( t('col_original') ) . '</th>'
      . '<th class="n" data-sort>' . e( t('col_size') ) . '</th><th data-sort>' . e( t('col_date') ) . '</th><th>' . e( t('col_actor') ) . '</th><th>' . e( t('col_expires') ) . '</th><th></th></tr></thead><tbody>';
    for my $q (@$rows) {
        $h .= '<tr><td>' . $self->account_link( $q->{cpuser} ) . '</td><td class="mono">' . ( $q->{kind} eq 'dir' ? '📁 ' : '' ) . e( $q->{orig_path} ) . ( $q->{kind} eq 'dir' ? '/' : '' ) . '</td>'
          . qq{<td class="n" data-v="$q->{bytes}">} . e( size( $q->{bytes} ) ) . qq{</td><td data-v="$q->{ts}">} . e( PhishingHunter::UI::Html::datetime( $q->{ts} ) ) . '</td>'
          . '<td>' . e( $q->{actor} ) . '</td><td>' . e( $days > 0 ? PhishingHunter::UI::Html::date( $q->{ts} + $days * 86400 ) : t('never') ) . '</td><td class="row-actions">'
          . $self->action_form( 'restore', { id => $q->{id} }, t('btn_restore'), 'btn sm', t( 'confirm_restore', path => $q->{orig_path} ) )
          . $self->action_form( 'purge', { id => $q->{id} }, t('btn_delete_now'), 'btn sm danger', t( 'confirm_purge', path => $q->{orig_path} ) ) . '</td></tr>';
    }
    return $h . '</tbody></table></div></div>';
}

# ====================================================================== configurações

our %INTS = (
    scan_interval_min => [ 10, 1440 ], max_file_kb => [ 64, 10240 ], score_suspicious => [ 10, 200 ], score_critical => [ 20, 300 ],
    new_file_days => [ 0, 30 ], quarantine_days => [ 0, 3650 ], auto_quarantine_score => [ 40, 300 ],
);
our @BOOLS = qw(alerts_enabled auto_quarantine);

sub page_settings {
    my ($self) = @_;
    my $s = PhishingHunter::Settings::all();
    my $field = sub {
        my ( $key, $type, $extra ) = @_;
        $type ||= 'number';
        my $help = PhishingHunter::UI::Lang::has("set_${key}_help") ? '<div class="help">' . e( t("set_${key}_help") ) . '</div>' : '';
        if ( $type eq 'bool' ) {
            return qq{<div class="field"><label><input type="hidden" name="s[$key]" value="0"><input type="checkbox" name="s[$key]" value="1"}
              . ( ( $s->{$key} // '0' ) eq '1' ? ' checked' : '' ) . '> ' . e( t("set_$key") ) . "</label>$help</div>";
        }
        if ( $type eq 'textarea' ) {
            return '<div class="field"><label>' . e( t("set_$key") ) . qq{</label><textarea name="s[$key]" rows="3">} . e( $s->{$key} ) . "</textarea>$help</div>";
        }
        my $range = $INTS{$key} ? qq{ min="$INTS{$key}[0]" max="$INTS{$key}[1]"} : '';
        return '<div class="field"><label>' . e( t("set_$key") ) . qq{</label><input type="$type" name="s[$key]" value="} . e( $s->{$key} ) . qq{"$range } . ( $extra // '' ) . ">$help</div>";
    };
    my $sel = sub {
        my ( $key, @opts ) = @_;
        return '<div class="field"><label>' . e( t("set_$key") ) . qq{</label><select name="s[$key]">}
          . join( '', map { '<option value="' . e( $_->[0] ) . '"' . ( ( $s->{$key} // '' ) eq $_->[0] ? ' selected' : '' ) . '>' . e( $_->[1] ) . '</option>' } @opts ) . '</select></div>';
    };
    my $panel = sub { my ( $title, @f ) = @_; return '<div class="panel"><h2>' . e( t($title) ) . '</h2><div class="settings-grid">' . join( '', @f ) . '</div></div>' };
    return '<form method="post" action="' . BASE . '?page=action">' . $self->csrf_field . '<input type="hidden" name="do" value="settings_save">'
      . $panel->( 'settings_general', $sel->( 'language', map { [ $_, $PhishingHunter::UI::Lang::LANGS{$_} ] } @PhishingHunter::UI::Lang::ORDER ),
        $field->('scan_interval_min'), $field->('max_file_kb'), $field->( 'exclude_users', 'text', 'placeholder="usuario1, usuario2"' ),
        $field->( 'exclude_paths', 'textarea' ) )
      . $panel->( 'settings_detection', $field->('score_suspicious'), $field->('score_critical'), $field->('new_file_days'), $field->( 'brands_extra', 'textarea' ) )
      . $panel->( 'settings_quarantine', $field->('quarantine_days'), $field->( 'auto_quarantine', 'bool' ), $field->('auto_quarantine_score') )
      . $panel->( 'settings_alerts', $field->( 'alerts_enabled', 'bool' ), $field->( 'alert_email', 'email', 'placeholder="' . e( PhishingHunter::Alerts::recipient() ) . '"' ),
        $sel->( 'alert_min_severity', [ critical => t('severity_critical') ], [ warning => t('alert_all') ] ) )
      . '<p><button class="btn primary">' . e( t('btn_save') ) . '</button></p></form>'
      . '<div class="panel"><h2>' . e( t('full_scan') ) . '</h2><p>' . e( t( 'full_scan_info', when => PhishingHunter::Settings::get_int('last_scan')
            ? PhishingHunter::UI::Html::datetime( PhishingHunter::Settings::get_int('last_scan') ) : t('never'), n => PhishingHunter::Settings::get_int( 'scan_interval_min', 30 ) ) ) . '</p>'
      . ( PhishingHunter::Settings::get_int('scan_all_requested') > PhishingHunter::Settings::get_int('last_scan')
        ? '<span class="tag tag-muted">⏳ ' . e( t('scan_queued') ) . '</span>' : $self->action_form( 'scan_all', {}, t('btn_scan_all'), 'btn primary' ) ) . '</div>';
}

sub save_settings {
    my ($self) = @_;
    my $in = $self->{req}->p_group('s');
    for my $k ( keys %INTS ) {
        next if !exists $in->{$k} || $in->{$k} !~ /\A\d+\z/;
        my ( $min, $max ) = @{ $INTS{$k} };
        my $v = $in->{$k};
        $v = $min if $v < $min;
        $v = $max if $v > $max;
        PhishingHunter::Settings::set( $k, $v );
    }
    for my $k (@BOOLS) { PhishingHunter::Settings::set( $k, $in->{$k} eq '1' ? 1 : 0 ) if exists $in->{$k}; }
    PhishingHunter::Settings::set( 'language', $in->{language} ) if exists $in->{language} && $PhishingHunter::UI::Lang::LANGS{ $in->{language} };
    PhishingHunter::Settings::set( 'alert_min_severity', $in->{alert_min_severity} ) if ( $in->{alert_min_severity} // '' ) =~ /\A(?:critical|warning)\z/;
    if ( exists $in->{alert_email} ) {
        my $m = $in->{alert_email};
        PhishingHunter::Settings::set( 'alert_email', $m ) if $m eq '' || $m =~ /\A[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+\z/;
    }
    PhishingHunter::Settings::set( 'exclude_users', join( ', ', grep { /\A[a-z0-9_.\-]{1,32}\z/i } split /[,\s]+/, $in->{exclude_users} ) ) if exists $in->{exclude_users};
    if ( exists $in->{exclude_paths} ) {
        my @p = grep { $_ ne '' && PhishingHunter::Quarantine::valid_rel( $_ =~ s/\*+/x/gr ) } map { s/^\s+|\s+$//gr } split /[\n,]+/, $in->{exclude_paths};
        PhishingHunter::Settings::set( 'exclude_paths', join( "\n", @p ) );
    }
    if ( exists $in->{brands_extra} ) {
        PhishingHunter::Settings::set( 'brands_extra', join( ', ', grep { length($_) > 2 && length($_) < 60 } map { s/^\s+|\s+$//gr } split /[\n,]+/, $in->{brands_extra} ) );
    }
    PhishingHunter::DB::dbh()->do('UPDATE files SET size = -1');    # regras mudaram: relê tudo na próxima varredura
    PhishingHunter::Util::audit( $self->{acl}->user, undef, 'settings', '' );
    return;
}

# ====================================================================== ações

sub handle_action {
    my ($self) = @_;
    my $req   = $self->{req};
    my $acl   = $self->{acl};
    my $go    = sub { $req->redirect( url( BASE, @_ ) ) };
    return $go->( page => 'dashboard', err => t('invalid_token') ) if !$acl->check_csrf( $req->p('csrf') );
    my $do    = $req->p('do');
    my $actor = $acl->user;
    my $scope = $acl->scope;
    return $go->( page => 'dashboard', err => t('access_denied') ) if ( $do eq 'scan_all' || $do eq 'settings_save' ) && !$acl->root;

    if ( $do eq 'detections' ) {
        my $op  = $req->p('op');
        my @ids = grep { /\A\d+\z/ } $req->p_all('ids');
        my @back = ( page => 'detections', user => $req->p('back_user') );
        return $go->( @back, err => t('nothing_selected') ) if !@ids;
        if ( $op eq 'ignore' || $op eq 'unignore' ) {
            my $r = PhishingHunter::Quarantine::ignore( $ids[0], $actor, $scope, $op eq 'unignore' );
            return $go->( page => 'detection', id => $ids[0], $r->{ok} ? ( ok => "done_$op" ) : ( err => $r->{error} ) );
        }
        my ( $n, %by_user, @err ) = (0);
        for my $id (@ids) {
            my $d = $self->{stats}->detection($id);
            if ( !$d || $d->{status} ne 'open' ) { next; }
            my $r = PhishingHunter::Quarantine::quarantine( $d->{cpuser}, $d->{path}, $actor, $id );
            if ( $r->{ok} ) { $n++; push @{ $by_user{ $d->{cpuser} } }, $d->{path} . ( $d->{kind} eq 'dir' ? '/' : '' ); }
            else            { push @err, "$d->{path}: $r->{error}"; }
        }
        if ( $req->p('notify') eq '1' ) { PhishingHunter::Alerts::notify_client( $_, $by_user{$_} ) for keys %by_user; }
        return $go->( @back, err => @err ? join( '; ', @err ) : t('nothing_allowed') ) if !$n;
        return $go->( @back, ok => 'done_quarantine', n => $n, ( @err ? ( err => join( '; ', @err ) ) : () ) );
    }
    if ( $do eq 'restore' || $do eq 'purge' ) {
        my $id = $req->p('id');
        my $r  = $do eq 'restore' ? PhishingHunter::Quarantine::restore( $id, $actor, $scope ) : PhishingHunter::Quarantine::purge( $id, $actor, $scope );
        return $go->( page => 'quarantine', $r->{ok} ? ( ok => "done_$do" ) : ( err => $r->{error} ) );
    }
    if ( $do eq 'scan' ) {
        my $user = $req->p('user');
        return $go->( page => 'accounts', err => t('access_denied') ) if !$acl->can($user);
        PhishingHunter::Quarantine::request_scan( $user, $actor );
        return $go->( $req->p('back') eq 'accounts' ? ( page => 'accounts' ) : ( page => 'detections', user => $user ), ok => 'done_scan_queued' );
    }
    if ( $do eq 'scan_all' ) {
        PhishingHunter::Settings::set( 'scan_all_requested', time );
        return $go->( page => 'settings', ok => 'done_scan_all' );
    }
    if ( $do eq 'settings_save' ) {
        $self->save_settings;
        return $go->( page => 'settings', ok => 'done_settings' );
    }
    return $go->( page => 'dashboard', err => 'ação desconhecida' );
}

1;
