package PhishingHunter::Rules;

# Phishing Hunter - regras de detecção
#
# Cada arquivo recebe pontos por sinal encontrado. Nenhum sinal sozinho condena um arquivo:
# a soma decide (padrão: 30 = suspeito, 60 = crítico). Os sinais vêm do que os kits de phishing
# e webshells costumam ter em comum:
#   - enviam o que a vítima digita para fora (bot do Telegram, webhook do Discord, mail() com $_POST,
#     arquivo .txt com senhas);
#   - imitam a tela de login de uma marca (título com o nome do banco/serviço + campo de senha/cartão);
#   - escondem o kit dos robôs de segurança (antibot, listas de bloqueio);
#   - usam código ofuscado ou executam comandos vindos da URL (webshell).
#
# Retorna { score, reasons => [ids], tags => {...}, snippets => [ { rule, line, text } ] }

use strict;
use utf8;
use warnings;

our %WEIGHT = (
    tg_exfil       => 25,
    discord_exfil  => 25,
    post_creds     => 20,
    mail_creds     => 30,    # e-mail fixo de fora da conta
    save_creds     => 30,
    results_file   => 35,
    webshell       => 45,
    obfuscated     => 30,
    js_obfuscated  => 15,
    php_in_uploads => 30,
    antibot        => 25,
    htaccess_block => 20,
    kit_name       => 10,
    password_form  => 10,
    card_form      => 15,
    bank_form      => 15,
    brand_title    => 25,
    form_external  => 15,
    new_file       => 10,
);

# Regras que indicam "tela de login falsa" e "envio dos dados" (usadas para achar a pasta do kit)
our @LOGIN_TAGS = qw(password_form card_form bank_form brand_title);
our @EXFIL_TAGS = qw(tg_exfil discord_exfil post_creds mail_creds save_creds results_file);

our @BRANDS = (
    # bancos e pagamentos (Brasil)
    'itaú', 'itau', 'bradesco', 'santander', 'caixa econ', 'caixa tem', 'internet banking caixa', 'banco do brasil', 'bb.com.br',
    'nubank', 'banco inter', 'sicredi', 'sicoob', 'banrisul', 'mercado pago', 'pagseguro', 'pagbank', 'picpay', 'c6 bank',
    'banco pan', 'banco original', 'will bank', 'cielo', 'serasa',
    # serviços e governo (Brasil)
    'correios', 'detran', 'receita federal', 'gov.br', 'meu inss', 'inss', 'enel', 'sabesp',
    'mercado livre', 'magalu', 'magazine luiza', 'americanas', 'shopee', 'casas bahia',
    # globais
    'paypal', 'apple id', 'icloud', 'microsoft', 'office 365', 'office365', 'outlook', 'onedrive', 'sharepoint', 'netflix',
    'amazon', 'gmail', 'google account', 'facebook', 'instagram', 'whatsapp', 'linkedin', 'docusign', 'adobe', 'dropbox',
    'binance', 'coinbase', 'metamask', 'trust wallet', 'dhl', 'fedex', 'roundcube', 'cpanel', 'webmail', 'zimbra',
);

# campo de senha/cartão lido direto do formulário ($_POST['senha'], $_REQUEST["cvv"]...)
my $POSTCRED = qr{\$_(?:post|request)\s*\[\s*['"]?(?:pass(?:word|wd)?|senha\w*|pwd|cvv2?|cvc|cc_?num\w*|card_?num\w*|cart[aã]o\w*|num_?cartao|cpf|otp|pin|assinatura\w*|ag[eê]ncia|conta)\b}i;
use constant SMALL => 30 * 1024;    # scripts de envio dos kits são pequenos (o wp-login.php tem ~50 KB)
# plugins de segurança guardam assinaturas de malware no próprio código
my $SECURITY_PLUGIN = qr{/wp-content/plugins/(?:security-malware-firewall|cleantalk[\w-]*|wordfence|sucuri-scanner|defender-security|wp-defender|better-wp-security|ithemes-security[\w-]*|malcare-security|gotmls|anti-malware[\w-]*|all-in-one-wp-security[\w-]*|ninjafirewall|wp-security-audit-log|wphospital[\w-]*|bulletproof-security|shield-security|wp-cerber|virusdie[\w-]*)/}i;
my $SHELL = qr{(?:filesman|wso\s*shell|wso_version|c99shell|c99_|r57shell|b374k|indoxploit|alfa\s*team|alfa_data|mini\s*shell|0byte\s*v|marijuana\s*shell)}i;

sub _type {
    my ($name) = @_;
    return 'htaccess' if $name eq '.htaccess';
    return 'php'  if $name =~ /\.(?:php[3-8]?|phtml|phar|inc)\z/i;
    return 'html' if $name =~ /\.(?:html?|shtml)\z/i;
    return 'js'   if $name =~ /\.js\z/i;
    return 'text' if $name =~ /\.(?:txt|log|csv|dat)\z/i;
    return;
}
sub interesting { return defined _type( $_[0] ) ? 1 : 0 }

sub brand_regex {
    my ($extra) = @_;
    my @b = ( @BRANDS, grep { length($_) > 2 } map { s/^\s+|\s+$//gr } split /[,\n]+/, lc( $extra // '' ) );
    my $alt = join '|', map { quotemeta } sort { length $b <=> length $a } @b;
    return qr{(?<![a-z0-9])($alt)(?![a-z0-9])}i;
}

# $c: { name, rel, content, ctime, now, new_days, domains => [], brand_re }
sub analyze {
    my ($c) = @_;
    my $type = _type( $c->{name} ) // return { score => 0, reasons => [], tags => {}, snippets => [] };
    my $s    = $c->{content} // '';
    my ( %hit, @snip );
    my $add = sub {
        my ( $id, $re ) = @_;
        return if $hit{$id};
        $hit{$id} = 1;
        push @snip, _snippet( $s, $re, $id ) if $re;
    };

    my $code = $type eq 'php' || $type eq 'html' || $type eq 'js';
    if ($code) {
        $add->( 'tg_exfil', qr{api\.telegram\.org/bot}i ) if $s =~ m{api\.telegram\.org/bot}i;
        $add->( 'discord_exfil', qr{discord(?:app)?\.com/api/webhooks/}i ) if $s =~ m{discord(?:app)?\.com/api/webhooks/}i;
    }
    if ( $type eq 'php' ) {
        my $small = length($s) <= SMALL;
        my $creds = $s =~ $POSTCRED;
        # kits mandam para um endereço fixo do invasor; sistemas legítimos mandam para o e-mail do próprio usuário
        if ( $small && $creds && $s =~ /\bmail\s*\(/i ) {
            my @ext = grep { my $d = lc( ( split /\@/ )[1] // '' ); !grep { $d eq $_ || $d =~ /\.\Q$_\E\z/ } @{ $c->{domains} || [] } }
              $s =~ /['"]\s*([A-Za-z0-9._%+\-]+\@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\s*['"]/g;
            $add->( 'mail_creds', qr{\bmail\s*\(}i ) if @ext;
        }
        $add->( 'save_creds', qr{(?:fopen|file_put_contents|fwrite)\s*\(}i )
          if $small && $creds && $s =~ /(?:fopen|file_put_contents|fwrite)\s*\(/i && $s =~ /\.(?:txt|log|html?|csv)['"]/i;
        # captura de senha/cartão só pesa quando o mesmo arquivo manda os dados para algum lugar
        $add->( 'post_creds', $POSTCRED )
          if $creds && ( $hit{tg_exfil} || $hit{discord_exfil} || $hit{mail_creds} || $hit{save_creds} || ( $small && $s =~ /curl_exec|file_get_contents\s*\(\s*['"]https?:/i ) );
        my $shell_re = qr{(?:(?:system|shell_exec|passthru|popen|proc_open|pcntl_exec|exec)\s*\(\s*(?:base64_decode\s*\(\s*)?\$_(?:get|post|request|cookie|server)|(?:eval|assert|create_function)\s*\(\s*(?:base64_decode\s*\(\s*)?(?:stripslashes\s*\(\s*)?\$_(?:get|post|request|cookie))}i;
        my $evalin = qr{(?:\beval|\bassert|create_function)\s*\([^;]{0,200}?\$_(?:get|post|request|cookie)\b}i;
        my %names;
        $names{ lc $1 }++ while $s =~ /($SHELL)/g;
        my $sig_list = keys %names >= 3 || $c->{rel} =~ $SECURITY_PLUGIN;    # lista de assinaturas de um antivírus
        if    ( $s =~ $shell_re )             { $add->( 'webshell', $shell_re ); }
        elsif ( $s =~ $evalin )               { $add->( 'webshell', $evalin ); }
        elsif ( %names && !$sig_list )        { $add->( 'webshell', $SHELL ); }
        my $obf = qr{(?:eval|assert)\s*\(\s*(?:@?\s*)?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|rawurldecode|hex2bin|convert_uudecode)\s*\(}i;
        $add->( 'obfuscated', $obf ) if $s =~ $obf || ( $s =~ /\beval\s*\(/i && $s =~ /[A-Za-z0-9+\/=]{4000,}|(?:\\x[0-9a-fA-F]{2}){60,}/ );
        if (   $c->{rel} =~ m{(?:\A|/)uploads/}
            && $c->{rel} !~ m{/(?:plugins|vendor|components|modules|libraries|node_modules|themes)/}
            && $s =~ /\$_(?:get|post|request|cookie|files|server)|eval\s*\(|assert\s*\(|base64_decode|gzinflate|system\s*\(|exec\s*\(|passthru|shell_exec|popen|proc_open|file_put_contents|fwrite|move_uploaded_file|curl_exec|fsockopen|include|require/i )
        {
            $add->('php_in_uploads');    # arquivos-guarda (index.php vazio, "silence is golden", 403) não contam
        }
        $add->('kit_name') if $c->{name} =~ /\A(?:rezult|result|res|send|sender|post|next|mailer|logs?|login2|verify|validation|confirm|card|cc|otp|sms|pin|finish|processing|submit|enviar|envia|dados)\d*\.php\z/i;
    }
    if ( $type eq 'php' || $type eq 'js' || $type eq 'htaccess' ) {
        my $ab = qr{(?:anti-?bots?\b|killbot|blocker\.php|\$banned_?ips?\b|phishtank|safebrowsing\.google|netcraft|crawlerdetect|bot_?checker|ip_?blacklist)}i;
        my %seen;
        $seen{ lc $1 }++ while $s =~ /($ab)/g;
        $add->( 'antibot', $ab ) if keys %seen >= 2 || ( $type eq 'php' && $c->{name} =~ /\A(?:anti-?bots?|blocker|killbot|bots?)\d*\.php\z/i );
    }
    if ( $type eq 'htaccess' ) {
        my $n = () = $s =~ /^\s*(?:deny\s+from|rewritecond\s+%\{(?:remote_addr|http_user_agent|remote_host)\})/gim;
        $add->( 'htaccess_block', qr{phishtank|netcraft|bitdefender|kaspersky|avast|sucuri|paypal}i )
          if $n >= 40 && $s =~ /phishtank|netcraft|bitdefender|kaspersky|avast|sucuri|paypal/i;
    }
    if ( $type eq 'php' || $type eq 'html' ) {
        my $pw   = qr{<input[^>]+type\s*=\s*["']?password|name\s*=\s*["']?(?:senha|password|passwd|pass)\b}i;
        my $card = qr{name\s*=\s*["']?(?:cvv2?|cvc|cc_?num(?:ber)?|card_?num(?:ber)?|cardnumber|ccnum|numero_?cartao|num_?cartao|cc_?exp|validade_?cartao)\b}i;
        my $bank = qr{name\s*=\s*["']?(?:ag[eê]ncia|agencia|conta_?corrente|senha_?(?:6|4|8|cartao|eletronica)|assinatura_?eletronica|codigo_?sms|cod_?sms|token_?sms|itoken)\b}i;
        $add->( 'password_form', $pw )   if $s =~ $pw;
        $add->( 'card_form',     $card ) if $s =~ $card;
        $add->( 'bank_form',     $bank ) if $s =~ $bank;
        if ( ( $hit{password_form} || $hit{card_form} || $hit{bank_form} ) && $s =~ m{<title[^>]*>(.{0,300}?)</title>}is ) {
            my $title = $1;
            if ( $c->{brand_re} && $title =~ $c->{brand_re} ) {
                my $brand = lc $1;
                ( my $b = $brand ) =~ s/[^a-z0-9]//g;
                my $own = grep { ( my $d = $_ ) =~ s/[^a-z0-9]//g; index( $d, $b ) >= 0 } @{ $c->{domains} || [] };
                $add->( 'brand_title', qr{<title[^>]*>}i ) if !$own;
            }
        }
        if ( $hit{password_form} && $s =~ m{<form[^>]+action\s*=\s*["']https?://([^/"'\s:]+)}i ) {
            my $host = lc $1;
            $add->( 'form_external', qr{<form[^>]+action\s*=\s*["']https?://}i ) if !grep { $host eq $_ || $host =~ /\.\Q$_\E\z/ } @{ $c->{domains} || [] };
        }
    }
    if ( $type eq 'html' || $type eq 'js' ) {
        my $jo = qr{(?:document\.write|eval)\s*\(\s*(?:unescape|atob|decodeuricomponent|window\.atob)\s*\(}i;
        $add->( 'js_obfuscated', $jo ) if $s =~ $jo && $s =~ /[A-Za-z0-9+\/=%]{1500,}/;
    }
    if ( $type eq 'text' || $type eq 'html' ) {
        # linhas curtas e soltas do tipo "Senha: 1234" (resultado de kit), não código-fonte com $password = ...
        my $line = qr{^[ \t]*(?:[\w ]{0,20}\b)?(?:pass(?:word)?|senha|pwd|cvv2?|cc_?num|cart[aã]o|card)\b[^\$\n]{0,10}?[:=|][ \t]*[^\s\$'"(;][^\n]{0,80}$}im;
        my $n = () = $s =~ /$line/g;
        $add->( 'results_file', $line ) if $n >= 3 && $s !~ /<\?php|\bfunction\b|\$[a-z_]+\s*=/i && ( $type eq 'text' || $s !~ /<(?:form|script|div)/i );
    }

    my $score = 0;
    $score += $WEIGHT{$_} for keys %hit;
    # arquivo novo reforça uma suspeita que já existe (nunca cria uma sozinho)
    if ( $score >= 30 && $c->{ctime} && $c->{now} && $c->{now} - $c->{ctime} <= ( $c->{new_days} // 3 ) * 86400 ) {
        $hit{new_file} = 1;
        $score += $WEIGHT{new_file};
    }
    my @reasons = sort { $WEIGHT{$b} <=> $WEIGHT{$a} || $a cmp $b } keys %hit;
    return { score => $score, reasons => \@reasons, tags => \%hit, snippets => [ grep {defined} @snip[ 0 .. ( $#snip < 5 ? $#snip : 5 ) ] ] };
}

# Linha (número e texto curto) onde a regra casou, para mostrar ao administrador
sub _snippet {
    my ( $s, $re, $rule ) = @_;
    return if $s !~ $re;
    my $pos   = $-[0];
    my $start = rindex( $s, "\n", $pos ) + 1;
    my $end   = index( $s, "\n", $pos );
    $end = length $s if $end < 0;
    my $text = substr( $s, $start, $end - $start );
    my $line = 1 + ( () = substr( $s, 0, $start ) =~ /\n/g );
    if ( length $text > 220 ) {
        my $off = $pos - $start - 80;
        $off = 0 if $off < 0;
        $text = ( $off ? '…' : '' ) . substr( $text, $off, 200 ) . '…';
    }
    $text =~ s/[\x00-\x08\x0b-\x1f\x7f]/ /g;
    $text =~ s/^\s+|\s+$//g;
    return { rule => $rule, line => $line, text => $text };
}

1;
