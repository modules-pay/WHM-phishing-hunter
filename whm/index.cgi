#!/usr/local/cpanel/3rdparty/bin/perl
# Phishing Hunter - entrada do plugin no WHM
# Instalado em: /usr/local/cpanel/whostmgr/docroot/cgi/phishinghunter/index.cgi (root 0755)

use strict;
use warnings;
use lib ( $ENV{PH_HOME} || '/usr/local/phishinghunter' ) . '/lib';
use lib '/usr/local/cpanel';    # Cpanel::Template (layout do WHM)

use PhishingHunter::WHM::App ();

PhishingHunter::WHM::App->new->run;
exit 0;
