<?php
/** The live list of records (home page and News): the product first, then the danger in the words of the source; newest first. Synthetic. */
define( 'ABSPATH', __DIR__ );
function cyberdat_research_dashboard() { return $GLOBALS['data']; }
function cyberdat_kev_view() { return array( 'cache' => array( 'catalog' => array( 'vulnerabilities' => array( array( 'cveID' => 'CVE-2026-1001', 'vendorProject' => 'Acme', 'product' => 'Acme Gateway', 'vulnerabilityName' => 'Acme Gateway Authentication Bypass Vulnerability' ), array( 'cveID' => 'CVE-2026-1002', 'vendorProject' => 'Globex', 'product' => 'Mail Server', 'vulnerabilityName' => 'Globex Mail Server Path Traversal Vulnerability' ) ) ) ) ); }
require __DIR__ . '/lib/theme-stubs.php';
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

$row  = static fn( $o ) => $o + array( 'source' => 'nvd', 'kind' => 'cve', 'severity' => 'Critical', 'published' => '2026-12-02 07:30:00', 'cve_ids' => array(), 'kev' => false, 'url' => 'https://example.org/' . $o['id'], 'title' => $o['id'], 'summary' => '' );
$data = array( 'chart_series' => array(), 'generated_at' => strtotime( '2026-12-03 UTC' ), 'feed' => array(
	$row( array( 'id' => 'CVE-2026-2001', 'summary' => 'Example Router before 7 allows attackers to restart it.' ) ),
	$row( array( 'id' => 'CVE-2026-2002', 'summary' => 'An issue allows attackers to read files.' ) ),
	$row( array( 'id' => 'CVE-2026-2003', 'summary' => 'Example Phone before 7 allows attackers to restart it.', 'severity' => 'Medium', 'published' => '2026-12-02 09:00:00' ) ),
	$row( array( 'id' => 'CVE-2026-2004', 'summary' => 'Example Phone before 7 allows attackers to restart it.', 'published' => '2026-12-02 08:00:00' ) ),
	$row( array( 'id' => 'CVE-2026-2005', 'summary' => 'Example Clock before 7 allows attackers to restart it.', 'published' => '2026-12-04 08:00:00' ) ),
	$row( array( 'id' => 'CVE-2026-2006', 'summary' => 'Example Lamp before 7 allows attackers to restart it.', 'url' => 'javascript:alert(1)' ) ),
	$row( array( 'id' => 'CVE-2026-1002', 'cve_ids' => array( 'CVE-2026-1002' ), 'kev' => true, 'severity' => 'Medium', 'published' => '2026-11-20 10:00:00', 'summary' => 'It has no words about a danger.' ) ),
	$row( array( 'id' => 'CVE-2026-1001', 'cve_ids' => array( 'CVE-2026-1001' ), 'source' => 'kev', 'kind' => 'kev', 'severity' => 'Unrated', 'title' => 'Acme Gateway Authentication Bypass Vulnerability', 'published' => '2026-11-21 00:00:00', 'summary' => 'Acme Gateway contains a flaw that could allow a remote attacker to log in without a password.' ) ),
	$row( array( 'id' => 'a1', 'source' => 'cert-eu', 'kind' => 'advisory', 'severity' => 'Unrated', 'title' => 'CVE-2026-2009' ) ),
	$row( array( 'id' => 'a2', 'source' => 'cert-eu', 'kind' => 'advisory', 'severity' => 'Unrated', 'title' => 'Critical flaw in Example Mail' ) ),
) );
$got  = array_map( static fn( $r ) => array( $r['tone'], $r['title'], $r['text'], $r['dated'] ), cyberdat_live_feed() );
same( array(
	array( 'cve', 'Example Phone', 'allows attackers to restart it', false ),
	array( 'advisory', 'Critical flaw in Example Mail', '', false ),
	array( 'cve', 'Example Router', 'allows attackers to restart it', false ),
	array( 'exploited', 'Acme Gateway', 'could allow a remote attacker to log in without a password', true ),
	array( 'exploited', 'Globex Mail Server', 'Path Traversal', false ),
), $got, 'newest first; no future, no unsafe address, no bare CVE number, the same line only once' );
same( 2, count( cyberdat_live_feed( 2 ) ), 'the list has its limit' );

$now = strtotime( '2026-12-27 12:00:00 UTC' );
foreach ( array( array( 20, false, 'just now' ), array( 12 * 60 + 5, false, '12 min ago' ), array( 3 * 3600 + 60, false, '3 h ago' ), array( 86399, false, '23 h ago' ), array( 86400, false, 'Dec 26' ), array( 12 * 3600, true, 'Dec 27' ), array( -60, false, 'Dec 27' ) ) as list( $age, $dated, $want ) ) {
	same( $want, cyberdat_feed_time( $now - $age, $dated, $now ), "$age s, " . ( $dated ? 'only a day' : 'with a time' ) );
}
foreach ( array( 'Fresh' => '', 'fresh · partial' => '', 'Projection pending · x' => '', 'Stale' => 'Delayed', 'Source error · retry' => 'Error', '' => '' ) as $status => $want ) { same( $want, cyberdat_status_word( $status ), "status $status" ); }
$button = cyberdat_records_figure( 1769, 'CISA KEV', array( 'group' => 'all', 'value' => 'kev' ), 'x"><b' );
same( true, str_contains( $button, 'data-drill-group="all" data-drill-value="kev"' ) && str_contains( $button, '1,769' ) && ! str_contains( $button, 'x"><b' ), 'a figure is a button with its list' );
same( false, str_contains( cyberdat_records_figure( 0, 'x', null, 'n' ), '<button' ), 'without records it is plain text' );
echo "PASS theme-signals: $n checks\n";
