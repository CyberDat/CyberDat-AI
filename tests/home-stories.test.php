<?php
/** Which stories the home page takes: the list of News, whatever format or post type; none stands twice; the logo of a company only where there is one. No WordPress. */
define( 'ABSPATH', __DIR__ );
function cyberdat_ai_news_active() { return true; }
function get_transient() { return array( 'catalog' => ' ai', 'rows' => $GLOBALS['rows'] ); }
function get_post_meta( $id, $key, $one = false ) { return '_cyberdat_featured_story' === $key && in_array( $id, $GLOBALS['marked'], true ) ? '1' : ''; }
function get_post( $p ) { return is_object( $p ) ? $p : (object) array( 'ID' => (int) $p ); }
function _prime_post_caches( ...$a ) {}
function wp_list_pluck( $a, $k ) { return array_column( array_map( 'get_object_vars', $a ), $k ); }
function get_header() {}
function cyberdat_section_hero( ...$a ) {} // tests/section-hero.test.php
function get_footer() {}
function get_template_part( $part, $name = null, $args = array() ) { $GLOBALS['blocks'][ basename( $part ) ] = $args; }
function cdca_publication_logo( $id ) { return 7 === $id ? array( 'url' => 'https://staging.cyberdat.eu/?a=1&b=2', 'width' => 300, 'height' => 100 ) : null; }
function esc_url( $s ) { return htmlspecialchars( $s, ENT_QUOTES, 'UTF-8' ); }
$GLOBALS['rows'] = array(); $GLOBALS['marked'] = array();
require __DIR__ . '/lib/theme-stubs.php';
$theme = __DIR__ . '/../wp-content/themes/cyberdat';
require $theme . '/inc/news.php';
require $theme . '/inc/editorial-lead.php';
$n    = 0;
$same = static function ( $want, $got, $label ) use ( &$n ) { ++$n; if ( $want !== $got ) { fwrite( STDERR, "FAIL $label\nwant " . var_export( $want, true ) . "\ngot  " . var_export( $got, true ) . "\n" ); exit( 1 ); } };
/** The home page with these stories: a letter is a story, newest first, c Cybersecurity, a AI, one hour apart. */
$page = static function ( string $kinds, array $marked, int $age ) use ( $theme ) {
	$GLOBALS['rows'] = array(); $GLOBALS['blocks'] = array(); $GLOBALS['marked'] = $marked;
	foreach ( '' === $kinds ? array() : str_split( $kinds ) as $i => $k ) { $GLOBALS['rows'][] = array( $i + 1, 'a' === $k ? 'ai' : 'cyber', time() - $age - $i * HOUR_IN_SECONDS, false, '', false ); }
	( static function () use ( $theme ) { require $theme . '/front-page.php'; } )();
	$b = $GLOBALS['blocks']; $ids = static fn( $list ) => array_map( static fn( $p ) => $p->ID, $list );
	return array( $b['hero']['story']->ID ?? 0, $ids( $b['briefing']['stories'] ), $ids( $b['ai-news']['stories'] ), $b['reading']['exclude'] );
};
if ( isset( $argv[1] ) ) { echo json_encode( $page( ...json_decode( base64_decode( $argv[1] ), true ) ) ); exit; }
// The list is read once per request, so every page is a process of its own.
$home = static fn( string $kinds, array $marked = array(), int $age = 0 ) => json_decode( (string) shell_exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' ' . base64_encode( json_encode( array( $kinds, $marked, $age ) ) ) ), true );
$same( array( 1, array( 2, 3, 4, 5, 6 ), array(), array( 1, 2, 3, 4, 5, 6 ) ), $home( 'ccccccccccc' ), 'the newest leads, the next five follow, without AI no block' );
$same( array( 1, array( 2, 3, 4, 5, 6 ), array( 9, 11 ), array( 1, 2, 3, 4, 5, 6, 9, 11 ) ), $home( 'accaccccaca' ), 'AI above is not repeated below' );
$same( array( 1, array( 2, 3 ), array(), array( 1, 2, 3 ) ), $home( 'aac' ), 'all AI stories stand above: no block' );
$same( array( 1, array(), array(), array( 1 ) ), $home( 'c' ), 'one story' );
$same( array( 0, array(), array(), array( 0 ) ), $home( '' ), 'none' );
$same( array( 3, array( 1, 2, 4, 5, 6 ) ), array_slice( $home( 'ccccccc', array( 3 ) ), 0, 2 ), 'a marked story of today leads' );
$same( 2, $home( 'cacc', array( 2, 4 ) )[0], 'of two marked ones the newest' );
$same( 1, $home( 'cccc', array( 2 ), DAY_IN_SECONDS - 1800 )[0], 'the mark ends 24 hours after the story came out' );
$same( 1, $home( 'cccc', array( 1 ), 30 * DAY_IN_SECONDS )[0], 'an old newest story still leads' );
$GLOBALS['rows'] = array( array( 1, 'cyber', 9, false, '', false ), array( 2, 'ai', 8, false, '', false ), array( 3, 'cyber', 7, false, '', false ) );
$same( array( 3 ), array_map( static fn( $p ) => $p->ID, cyberdat_news_posts( 'cyber', 1, array( '1' ) ) ), 'a topic, without what stands above' );
$same( array( 'cyber', 'ai', '' ), array_map( 'cyberdat_news_topic_of', array( 1, '2', 99 ) ), 'the topic of a story' );
$same( '<img class="nl-logo" src="https://staging.cyberdat.eu/?a=1&amp;b=2" width="300" height="100" alt="" decoding="async" loading="lazy">', cyberdat_news_logo( 7 ), 'the logo of the cover' );
$same( '', cyberdat_news_logo( 8 ), 'no logo on the cover: nothing, also no empty place' );
echo "PASS home-stories: $n checks\n";
