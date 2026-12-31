<?php
/** News: topics, addresses, what a story is, and that "No fix yet" needs a plain statement. Synthetic, no WordPress, no database. */
define( 'ABSPATH', __DIR__ );
function user_trailingslashit( $s ) { return rtrim( $s, '/' ) . '/'; }
function add_query_arg( $k, $v, $url ) { return $url . '?' . $k . '=' . $v; }
function cyberdat_ai_news_active() { return true; }
function get_transient() { return array( 'catalog' => ' ai', 'rows' => $GLOBALS['rows'] ); }
require __DIR__ . '/lib/theme-stubs.php';
$GLOBALS['rows'] = array( array( 9, 'cyber', 900, true, 'vulnerabilities', false ), array( 8, 'ai', 800, false, '', false ), array( 7, 'cyber', 700, false, 'investigations', false ), array( 6, 'cyber', 600, false, '', false ) );
require __DIR__ . '/../wp-content/themes/cyberdat/inc/news.php';
$n = 0;
function same( $want, $got, $label ) { global $n; ++$n; if ( $want !== $got ) { fwrite( STDERR, "FAIL $label\nwant " . var_export( $want, true ) . "\ngot  " . var_export( $got, true ) . "\n" ); exit( 1 ); } }
$ids   = static fn( ...$a ) => array_column( cyberdat_news_rows( ...$a ), 0 );
$story = static fn( $text, $title = 'A story' ) => (object) array( 'post_title' => $title, 'post_excerpt' => '', 'post_content' => $text );

same( array( 9, 8, 7, 6 ), $ids(), 'All news holds AI too, newest first' );
same( array( 9, 7, 6 ), $ids( 'cyber' ), 'Cybersecurity is everything without a topic of its own' );
same( array( 8 ), $ids( 'ai' ), 'AI' );
same( array(), $ids( 'crypto' ), 'Crypto security waits for its first story' );
same( array( array( 9 ), array( 9 ), array( 7 ) ), array( $ids( 'cyber', 'exploited' ), $ids( 'cyber', 'vulnerabilities' ), $ids( 'cyber', 'investigations' ) ), 'views' );

$base = 'https://staging.cyberdat.eu/';
same( array( "{$base}news/", "{$base}news/page/2/", "{$base}news/cybersecurity/", "{$base}news/cybersecurity/page/3/?show=exploited", "{$base}news/crypto-security/", "{$base}news/ai/" ),
	array( cyberdat_news_url(), cyberdat_news_url( '', '', 2 ), cyberdat_news_url( 'cyber' ), cyberdat_news_url( 'cyber', 'exploited', 3 ), cyberdat_news_url( 'crypto' ), cyberdat_news_url( 'ai' ) ), 'addresses' );
foreach ( cyberdat_news_topics() as $key => $topic ) { same( true, isset( $topic['label'], $topic['title'], $topic['about'], $topic['tone'] ) && ( isset( $topic['slug'] ) || isset( $topic['type'] ) ), "topic $key is complete" ); }

same( 'investigations', cyberdat_news_kind( $story( '<span class="cdca-article-badge">Attack investigation</span> CVE-2026-1234' ) ), 'an investigation stays one, also with a CVE' );
same( 'vulnerabilities', cyberdat_news_kind( $story( '<p>About CVE-2026-1234.</p>' ) ), 'a story about a CVE' );
same( '', cyberdat_news_kind( $story( '<p>A conference.</p>' ) ), 'neither' );

foreach ( array(
	'There is no patch yet.' => true, 'There is no fix available.' => true, 'The vendor has not released a patch.' => true, 'No security update is available.' => true,
	'The source names no fix.' => false, 'No fix named.' => false, 'A patch is available.' => false, 'It fixes a flaw.' => false,
) as $text => $want ) { same( $want, cyberdat_news_no_fix( $story( "<p>$text</p>" ) ), $text ); }
same( false, cyberdat_news_no_fix( $story( '<dd class="cdca-article-fact-fixed_in">7.2</dd><p>There is no patch yet.</p>' ) ), 'never beside a fixed version' );
same( array( 0, 1, 1, 1, 1, 2, 3, 4, 4, 4 ), array_map( 'cyberdat_news_top', array( 0, 1, 2, 3, 4, 5, 6, 7, 8, 100 ) ), 'at the top: at most four, and at least three stories stay in the list as long as there are enough' );
$now = gmmktime( 16, 30, 0, 12, 31, 2026 );
same( array( 'Today 16:20 UTC', 'Yesterday 23:50 UTC', 'Dec 29', 'Dec 31, 2025' ), array_map( static fn( $t ) => cyberdat_news_time( $t, $now ), array( $now - 600, $now - 16 * 3600 - 2400, $now - 2 * DAY_IN_SECONDS, $now - 365 * DAY_IN_SECONDS ) ), 'the time says that it is UTC' );
$clock = cyberdat_news_clock( (object) array( 'post_date_gmt' => '2025-06-01 16:20:00' ) );
same( '<time datetime="2025-06-01T16:20:00Z" data-local-time>Jun 1, 2025</time>', $clock, 'an element the script puts on the clock of the reader' );
echo "PASS theme-news: $n checks\n";
