package PhishingHunter::UI::Html;

# Phishing Hunter - formatação e componentes HTML (WHM e cPanel)
# Os gráficos são desenhados no navegador pelo app.js a partir de JSON embutido na página.

use strict;
use utf8;
use warnings;

use POSIX ();
use PhishingHunter ();
use PhishingHunter::Util ();
use PhishingHunter::UI::Lang ();

use Exporter 'import';
our @EXPORT_OK = qw(e t num pct url size);

# Ordem fixa das categorias (a cor acompanha a categoria, nunca a posição)
our @CATEGORY_ORDER = qw(web mail db backups logs cache temp other);

sub t { return PhishingHunter::UI::Lang::t(@_) }

sub e {
    my ($s) = @_;
    $s = '' if !defined $s;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}

sub _sep { return PhishingHunter::UI::Lang::code() eq 'en' ? ( '.', ',' ) : ( ',', '.' ) }

sub num {
    my ( $n, $dec ) = @_;
    $n   ||= 0;
    $dec ||= 0;
    my ( $dp, $th ) = _sep();
    my $s = sprintf( "%.${dec}f", $n );
    my ( $int, $frac ) = split /\./, $s;
    my $neg = $int =~ s/\A-//;
    1 while $int =~ s/(\d)(\d{3})(?!\d)/$1$th$2/;
    return ( $neg ? '-' : '' ) . $int . ( defined $frac ? $dp . $frac : '' );
}

sub pct {
    my ( $part, $total, $dec ) = @_;
    return '0%' if !$total;
    return num( $part * 100 / $total, defined $dec ? $dec : 1 ) . '%';
}

sub size { return PhishingHunter::Util::human_bytes( $_[0], ( _sep() )[0] ) }

# Variação com sinal: "+1,2 GB" / "−300 MB"
sub delta {
    my ($b) = @_;
    return '—' if !defined $b;
    return '0 B' if !$b;
    return ( $b > 0 ? '+' : '−' ) . size( abs $b );
}

sub locale {
    my %m = ( pt_BR => 'pt-BR', en => 'en-US', es => 'es-ES' );
    return $m{ PhishingHunter::UI::Lang::code() } || 'pt-BR';
}

sub datetime {
    my ($ts) = @_;
    return '—' if !$ts;
    return POSIX::strftime( PhishingHunter::UI::Lang::code() eq 'en' ? '%Y-%m-%d %H:%M' : '%d/%m/%Y %H:%M', localtime $ts );
}

sub date {
    my ($ts) = @_;
    return '—' if !$ts;
    return POSIX::strftime( PhishingHunter::UI::Lang::code() eq 'en' ? '%Y-%m-%d' : '%d/%m/%Y', localtime $ts );
}

sub ago {
    my ($ts) = @_;
    return '—' if !$ts;
    my $d = time - $ts;
    $d = 0 if $d < 0;
    return t( 'ago_seconds', n => $d )                 if $d < 60;
    return t( 'ago_minutes', n => int( $d / 60 ) )     if $d < 3600;
    return t( 'ago_hours',   n => int( $d / 3600 ) )   if $d < 86400;
    return t( 'ago_days',    n => int( $d / 86400 ) );
}

sub uri_escape {
    my ($s) = @_;
    $s = '' if !defined $s;
    utf8::encode($s) if utf8::is_utf8($s);
    $s =~ s/([^A-Za-z0-9\-_.~])/sprintf('%%%02X', ord $1)/ge;
    return $s;
}

# url('index.cgi', page => 'x', user => 'y') — ignora valores vazios
sub url {
    my ( $base, @pairs ) = @_;
    my @q;
    while (@pairs) {
        my ( $k, $v ) = splice( @pairs, 0, 2 );
        next if !defined $v || $v eq '';
        push @q, uri_escape($k) . '=' . uri_escape($v);
    }
    return @q ? "$base?" . join( '&', @q ) : $base;
}

sub _json_block {
    my ($data) = @_;
    my $json = PhishingHunter::Util::json_encode($data);
    utf8::decode($json);
    $json =~ s{</}{<\\/}g;
    return '<script type="application/json">' . $json . '</script>';
}

sub _labels {
    my ( $dp, $th ) = _sep();
    return { dec => $dp, empty => t('no_data') };
}

# Barras horizontais (tamanhos): [ { label, value, sub?, href? } ]
sub chart_hbars {
    my ( $rows, $limit, $fmt ) = @_;
    return '<div class="ph-chart" data-kind="hbars">' . _json_block( {
        rows  => [ map { { label => "$_->{label}", value => $_->{value} + 0, ( $_->{sub} ? ( sub => "$_->{sub}" ) : () ), ( $_->{href} ? ( href => $_->{href} ) : () ) } } @$rows ],
        limit => $limit || 10,
        fmt   => $fmt // 'bytes',
        %{ _labels() },
    } ) . '</div>';
}

# Colunas de uma série (uso por dia): [ { label, value } ]
sub chart_columns {
    my ( $series, $aria, $fmt ) = @_;
    return '<div class="ph-chart" data-kind="columns">' . _json_block( {
        series => [ map { { label => "$_->{label}", value => $_->{value} + 0 } } @$series ],
        aria   => $aria // '',
        fmt    => $fmt // 'bytes',
        %{ _labels() },
    } ) . '</div>';
}

# Barra de composição por categoria (cores na ordem fixa de @CATEGORY_ORDER)
sub chart_stack {
    my ($cats) = @_;
    my @parts;
    for my $i ( 0 .. $#CATEGORY_ORDER ) {
        my $k = $CATEGORY_ORDER[$i];
        push @parts, { key => $k, slot => $i + 1, label => t("cat_$k"), value => ( $cats->{$k} // 0 ) + 0 };
    }
    return '<div class="ph-chart" data-kind="stack">' . _json_block( { parts => \@parts, %{ _labels() } } ) . '</div>';
}

# Medidor de uso (barra) com as cores de estado
sub meter {
    my ( $used, $total, $warn, $crit ) = @_;
    my $p = $total ? $used * 100 / $total : 0;
    $p = 100 if $p > 100;
    my $cls = $p >= ( $crit // 95 ) ? ' bad' : $p >= ( $warn // 85 ) ? ' warn' : '';
    return sprintf( '<div class="meter%s" role="meter" aria-valuenow="%.0f" aria-valuemin="0" aria-valuemax="100"><div style="width:%.1f%%"></div></div>', $cls, $p, $p );
}

sub finding_label { return t( 'finding_' . $_[0] ) }

sub severity_tag {
    my ($s) = @_;
    my %c = ( critical => 'bad', warning => 'warn', info => 'muted' );
    my %i = ( critical => '✕', warning => '⚠', info => 'ℹ' );
    return '<span class="tag tag-' . ( $c{$s} || 'muted' ) . '">' . ( $i{$s} || '•' ) . ' ' . e( t("severity_$s") ) . '</span>';
}

sub asset {
    my ($name) = @_;
    my $dir = $ENV{PH_ASSETS} || PhishingHunter::share_dir() . '/assets';
    open( my $fh, '<:encoding(UTF-8)', "$dir/$name" ) or return '';
    local $/;
    my $c = <$fh>;
    close $fh;
    $c =~ s{</(script|style)}{<\\/$1}gi;    # não deixa o conteúdo fechar a tag inline
    return $c;
}

sub empty { return '<div class="chart-empty">' . e( $_[0] ) . '</div>' }

1;
