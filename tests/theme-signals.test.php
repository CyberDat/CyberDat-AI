<?php
/** Threat signals of the home page: the product first, then the danger in the words of the source; what CISA lists comes first. Synthetic. */
define( 'ABSPATH', __DIR__ );
function __( $t ) { return $t; }
function cyberdat_research_dashboard() { return $GLOBALS['data']; }
function cyberdat_kev_view() { return array( 'cache' => array( 'catalog' => array( 'vulnerabilities' => array( array( 'cveID' => 'CVE-2026-1001', 'vendorProject' => 'Acme', 'product' => 'Acme Gateway', 'vulnerabilityName' => 'Acme Gateway Authentication Bypass Vulnerability' ), array( 'cveID' => 'CVE-2026-1002', 'vendorProject' => 'Globex', 'product' => 'Mail Server', 'vulnerabilityName' => 'Globex Mail Server Path Traversal Vulnerability' ) ) ) ) ); }
function cyberdat_stories() { return array(); }
function get_option() { return ''; }
require __DIR__ . '/../wp-content/themes/cyberdat/inc/home-signals.php';
$n = 0;
function same( $want, $got, $label ) { global $n; ++$n; if ( $want !== $got ) { fwrite( STDERR, "FAIL $label\nwant " . var_export( $want, true ) . "\ngot  " . var_export( $got, true ) . "\n" ); exit( 1 ); } }

foreach ( array(
	'Acme Router before 2.1 allows remote attackers to restart the device.' => 'Acme Router',
	'Acme Router 7 v2.1.0 is vulnerable to SQL injection.' => 'Acme Router',
	'The Acme Forms plugin for WordPress is vulnerable to SQL injection.' => 'Acme Forms plugin for WordPress',
	'In the Linux kernel, the following vulnerability has been resolved: x.' => 'Linux kernel',
	'A vulnerability in the VPN web server of Globex Secure Firewall could allow an attacker to run code.' => 'Globex Secure Firewall',
	'A flaw in the Audio, Web and Video Conferencing (AWV) component of Acme Collab could allow an attacker to log in.' => 'Acme Collab',
	'Improper access control in Acme Office Portal allows an attacker to read files.' => 'Acme Office Portal',
	'Improper Input Validation vulnerability in Acme Cat.Cat from 11.0 did not parse headers.' => 'Acme Cat',
	// no product, or only a file, a function or a kind of flaw: nothing is guessed
	'An issue was discovered that allows attackers to read files.' => '',
	'SQL injection allows remote attackers to read the database.' => '',
	'HtmlUtil.escapeRedirect in versions before 7 can be circumvented.' => '',
	'A buffer overflow in login.php allows attackers to run code.' => '',
	'Authentication bypass in ICS before 2.1 allows attackers to run commands.' => '',
	'Synthetic.' => '',
	'Exploitation could allow an attacker to run code.' => '',
	'Widget contains a flaw that allows an attacker to run code.' => 'Widget',
) as $text => $want ) { same( $want, cyberdat_signal_product( $text ), $text ); }

same( 'could allow an unauthenticated attacker to read messages', cyberdat_signal_danger( 'A flaw in X could allow an unauthenticated attacker to read messages. More.' ), 'the hedge stays' );
same( 'could also enable server-side request forgery', cyberdat_signal_danger( 'If Y is installed, the redirect could also enable server-side request forgery.' ), 'the hedge stays with a word between' );
same( 'may lead to code execution', cyberdat_signal_danger( 'Opening a file may lead to code execution.' ), 'leads to' );
same( '', cyberdat_signal_danger( 'The product does not check the length.' ), 'no danger, no guess' );
$long = cyberdat_signal_danger( 'X allows an attacker to ' . str_repeat( 'read another file and ', 12 ) . 'stop.' );
same( true, mb_strlen( $long ) <= 119 && str_ends_with( $long, '…' ) && ! str_contains( $long, 'rea…' ), 'cut at a word' );

$row  = static fn( $o ) => $o + array( 'source' => 'nvd', 'kind' => 'cve', 'severity' => 'Critical', 'published' => '2026-12-02 00:00:00', 'cve_ids' => array(), 'kev' => false, 'url' => 'https://example.org/' . $o['id'], 'title' => $o['id'], 'summary' => '' );
$data = array( 'chart_series' => array(), 'generated_at' => strtotime( '2026-12-03 UTC' ), 'feed' => array(
	$row( array( 'id' => 'CVE-2026-2001', 'summary' => 'Example Router before 7 allows attackers to restart it.' ) ),
	$row( array( 'id' => 'CVE-2026-2002', 'summary' => 'An issue allows attackers to read files.' ) ),
	$row( array( 'id' => 'CVE-2026-2003', 'summary' => 'Example Phone before 7 allows attackers to restart it.', 'severity' => 'Medium' ) ),
	$row( array( 'id' => 'CVE-2026-1002', 'cve_ids' => array( 'CVE-2026-1002' ), 'kev' => true, 'severity' => 'Medium', 'published' => '2026-11-20 00:00:00', 'summary' => 'It has no words about a danger.' ) ),
	$row( array( 'id' => 'CVE-2026-1001', 'cve_ids' => array( 'CVE-2026-1001' ), 'source' => 'kev', 'kind' => 'kev', 'severity' => 'Unrated', 'title' => 'Acme Gateway Authentication Bypass Vulnerability', 'published' => '2026-11-21 00:00:00', 'summary' => 'Acme Gateway contains a flaw that could allow a remote attacker to log in without a password.' ) ),
	$row( array( 'id' => 'a1', 'source' => 'cert-eu', 'kind' => 'advisory', 'severity' => 'Unrated', 'title' => 'CVE-2026-2009' ) ),
	$row( array( 'id' => 'a2', 'source' => 'cert-eu', 'kind' => 'advisory', 'severity' => 'Unrated', 'title' => 'Critical flaw in Example Mail' ) ),
) );
$got  = array_map( static fn( $r ) => array( $r['kind'], $r['title'], $r['danger'], $r['exploited'] ), cyberdat_home_signals() );
same( array(
	array( 'kev', 'Acme Gateway', 'could allow a remote attacker to log in without a password', true ),
	array( 'cve', 'Globex Mail Server', 'Path Traversal', true ),
	array( 'cve', 'Example Router', 'allows attackers to restart it', false ),
	array( 'advisory', 'Critical flaw in Example Mail', '', false ),
), array_values( array_filter( $got ) ), 'CISA first, then the newest; a CVE without a product is not there' );
echo "PASS theme-signals: $n checks\n";
