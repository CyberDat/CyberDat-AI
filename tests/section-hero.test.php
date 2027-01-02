<?php
/** What the heads of the sections say and show: stories, exploited CVE, countries, tools, tiles; nothing of a headline can end the JSON. Synthetic, no WordPress. */
define( 'ABSPATH', __DIR__ );
$theme = __DIR__ . '/../wp-content/themes/cyberdat';
function user_trailingslashit( $s ) { return rtrim( $s, '/' ) . '/'; }
function add_query_arg( $k, $v, $url ) { return $url . '?' . $k . '=' . $v; }
function cyberdat_ai_news_active() { return true; }
function get_transient() { return array( 'catalog' => ' ai', 'rows' => $GLOBALS['rows'] ); }
function get_theme_file_path( $p ) { return $GLOBALS['theme'] . $p; }
function get_theme_file_uri( $p ) { return 'https://staging.cyberdat.eu/theme' . $p; }
function cyberdat_theme_asset_version( $p ) { return is_file( $GLOBALS['theme'] . $p ) ? '7' : 'missing'; }
function get_post( $p ) { return is_object( $p ) ? $p : ( $GLOBALS['posts'][ $p ] ?? null ); }
function get_the_title( $p ) { return $p->post_title; }
function _prime_post_caches( ...$a ) {}
function wp_json_encode( $v, $f = 0 ) { return json_encode( $v, $f ); }
function cyberdat_story_kev( $p ) { return preg_match( '/CVE-\d+-\d+/', $p->post_content, $m ) ? $m[0] : ''; }
function cyberdat_available_tools() { return $GLOBALS['tools']; }
function cyberdat_section_open( $s ) { return false; }
function cyberdat_guide_names() { return $GLOBALS['guides']; }
function cyberdat_guide_book() { return array( 'hub' => array( 'h1' => 'Security Guides', 'text' => 'One task, one guide.' ) ); }
function cyberdat_threat_map_snapshot() { return $GLOBALS['snapshot']; }
function _n( $one, $many, $n ) { return 1 === $n ? $one : $many; }
function wp_date( $f, $t = null ) { return gmdate( $f, $t ?? time() ); }
$now = time();
// The case of a process: the index of stories is read once per request.
$case = json_decode( base64_decode( $argv[1] ?? '' ), true ) ?: array( 'stories' => 15 );
$GLOBALS['rows'] = $GLOBALS['posts'] = array(); $GLOBALS['tools'] = array(); $GLOBALS['snapshot'] = null;
for ( $i = 0; $i < $case['stories']; $i++ ) {
	$id = 100 - $i; $ai = ! isset( $case['no_ai'] ) && 1 === $i % 3; $hot = ! $ai && in_array( $i, $case['hot'] ?? array(), true );
	$GLOBALS['rows'][]       = array( $id, $ai ? 'ai' : 'cyber', $now - $i * 3600, $hot, $ai ? '' : ( isset( $case['investigations'] ) && 0 === $i % 2 ? 'investigations' : 'vulnerabilities' ), false );
	$GLOBALS['posts'][ $id ] = (object) array( 'ID' => $id, 'post_title' => $case['title'] ?? "Story $id", 'post_excerpt' => '', 'post_content' => $hot ? "About CVE-2030-$id" . '00.' : 'About CVE-2030-1.', 'post_date_gmt' => gmdate( 'Y-m-d H:i:s', $now - $i * 3600 ), 'post_status' => 'publish' );
}
require __DIR__ . '/lib/theme-stubs.php';
require $theme . '/inc/news.php';
require $theme . '/inc/section-hero.php';
require $theme . '/inc/threat-map/core.php';
require $theme . '/inc/threat-map/view.php';
if ( isset( $argv[1] ) ) {
	$c = cyberdat_section_hero_content( $case['page'] );
	echo json_encode( array( 'title' => $c['title'], 'facts' => $c['facts'], 'data' => $c['data'], 'tiles' => cyberdat_news_tiles(), 'json' => cyberdat_scene_json( $c['data'] ) ) );
	exit;
}
$n    = 0;
$same = static function ( $want, $got, $label ) use ( &$n ) { ++$n; if ( $want !== $got ) { fwrite( STDERR, "FAIL $label\nwant " . var_export( $want, true ) . "\ngot  " . var_export( $got, true ) . "\n" ); exit( 1 ); } };
$run  = static fn( $page, $stories, $more = array() ) => json_decode( (string) shell_exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' ' . base64_encode( json_encode( array( 'page' => $page, 'stories' => $stories ) + $more ) ) ), true );

// Stories on the wall
foreach ( array( 0 => 0, 1 => 1, 3 => 3, 13 => 12 ) as $have => $want ) { $r = $run( 'news', $have ); $same( array( $want, 0 === $have ? 0 : 2 ), array( count( $r['data']['stories'] ), count( $r['facts'] ) ), "$have stories: at most twelve, no number for none" ); }
$same( '1 story', $run( 'news', 1 )['facts'][0], 'singular' );
$same( array( '13 stories' ), array_slice( $run( 'home', 13 )['facts'], 0, 1 ), 'plural, and no tools when there are none' );
$r = $run( 'news', 13, array( 'hot' => array( 3 ) ) ); $s = $r['data']['stories'];
$same( array( 'Story 100', 'Story 99', 'Story 98' ), array_slice( array_column( $s, 'title' ), 0, 3 ), 'newest first' );
$same( array( true, true ), array( in_array( $s[1]['art'], array( 'chip', 'net' ), true ), in_array( $s[0]['art'], array( 'code', 'key', 'tree', 'chart', 'rack', 'bars' ), true ) ), 'the drawing follows the kind of story' );
$same( array( 'cyber', 'ai', 'exploited' ), array( $s[0]['tone'], $s[1]['tone'], $s[3]['tone'] ), 'and its tone' );
$same( array( $s[0]['art'], $s[0]['seed'] ), array( $run( 'news', 4 )['data']['stories'][0]['art'], $run( 'news', 4 )['data']['stories'][0]['seed'] ), 'a story keeps its drawing' );
$GLOBALS['rows'] = array( array( 90, 'cyber', 1, false, '', false ), array( 89, 'ai', 1, false, '', false ) ); foreach ( array( 91, 90, 89 ) as $id ) { $GLOBALS['posts'][ $id ] = (object) array( 'ID' => $id, 'post_title' => "Story $id" ); }
$same( array( 'Story 89' ), array_column( cyberdat_scene_stories( array( $GLOBALS['rows'][1] ) ), 'title' ), 'only what the list of News holds, never a draft or another post' );

// The exploited CVE
$same( array( 'CVE-2030-9700', '' ), array( $run( 'cyber', 9, array( 'hot' => array( 3, 5 ) ) )['data']['cve'], $run( 'cyber', 9 )['data']['cve'] ), 'of the newest exploited story, otherwise none' );
$same( array( 'title' => 'AI News', 'facts' => array( '3 stories' ) ), array_intersect_key( $run( 'ai', 9 ), array( 'title' => 1, 'facts' => 1 ) ), 'AI' );
$same( array(), $run( 'ai', 9, array( 'no_ai' => 1 ) )['facts'], 'AI without stories: no number' );

// Escaping
$bad = '"A" & <b>x</b> </script><script>1</script> &lt;script&gt; it\'s ' . "\u{2028}" . 'x';
$r   = $run( 'news', 2, array( 'title' => $bad ) );
$same( 0, preg_match( '/[<>&\']/', $r['json'] ), 'no character of a headline can end the element or start markup' );
$same( $r['data']['stories'][0]['title'], json_decode( $r['json'], true )['stories'][0]['title'], 'and the words are whole' );
$same( true, str_starts_with( $r['data']['stories'][0]['title'], '"A" & x' ) && str_contains( $r['data']['stories'][0]['title'], '<script> it\'s' ), 'a tag goes, an escaped word stays a word' );
$same( '{}', cyberdat_scene_json( array() ), 'no data is an object too' );

// Tiles
$tiles = static fn( $r ) => array_column( $r['tiles'], 'title' );
$same( array( 'Vulnerabilities', 'Investigations', 'AI' ), $tiles( $run( 'news', 9, array( 'investigations' => 1 ) ) ), 'three topics' );
$same( array( 'Vulnerabilities', 'AI' ), $tiles( $run( 'news', 9 ) ), 'no investigation: no tile' );
$same( array( array(), array() ), array( $run( 'news', 9, array( 'no_ai' => 1 ) )['tiles'], $run( 'news', 0 )['tiles'] ), 'less than two topics: no block' );
$t = $run( 'news', 9, array( 'investigations' => 1 ) )['tiles'];
$same( array( array( 'cyber', 'spread', 'ai' ), 'https://staging.cyberdat.eu/news/cybersecurity/?show=vulnerabilities', 'https://staging.cyberdat.eu/news/cybersecurity/?show=investigations', 'https://staging.cyberdat.eu/news/ai/' ), array( array_column( $t, 'scene' ), $t[0]['url'], $t[1]['url'], $t[2]['url'] ), 'scenes and addresses' );
foreach ( array( 'home', 'news', 'ai', 'tools', 'guides', 'intelligence', 'cyber', 'crypto' ) as $key ) { $same( true, is_file( $theme . cyberdat_scene_path( cyberdat_section_hero_scene( $key ) ) ), "the scene of $key is a file" ); }
$same( 'cyber', cyberdat_section_hero_scene( 'crypto' ), 'Crypto security has the scene of Cybersecurity' );

// Countries, from the snapshot of the map
$store = new CDTM_Memory_Store(); defined( 'CYBERDAT_CLOUDFLARE_RADAR_TOKEN' ) || define( 'CYBERDAT_CLOUDFLARE_RADAR_TOKEN', 'test' );
CDTM::sync_layer( $store, static fn( $url ) => array( 'code' => 200, 'headers' => array(), 'body' => file_get_contents( __DIR__ . '/fixtures/threat-map/radar-l7-target-7d.json' ) ), 'radar', $now, true );
$snap  = CDTM::snapshot( $store ); $places = cyberdat_scene_places( $snap, $now );
$map   = array_slice( array_values( array_filter( CDTM_View::model( $snap, $now )['layers'], static fn( $l ) => 'radar' === $l['id'] ) )[0]['periods']['7d']['top'], 0, 4 );
$same( array_map( static fn( $r ) => array( $r['name'], round( $r['n'], 1 ) ), $map ), array_map( static fn( $p ) => array( $p['name'], $p['share'] ), $places ), 'the first four of the map, with its shares' );
$same( array( 4, true ), array( count( $places ), $places[0]['lat'] > 25 && $places[0]['lat'] < 50 && $places[0]['lon'] < -90 && $places[0]['lon'] > -110 ), 'the United States lie where they are' );
$same( array( array(), array(), array() ), array( cyberdat_scene_places( null, $now ), cyberdat_scene_places( $snap, $now + 5 * 86400 ), cyberdat_scene_places( CDTM::rebuild_snapshot( new CDTM_Memory_Store(), $now ), $now ) ), 'no data or old data: no place' );
$points = json_decode( file_get_contents( $theme . '/assets/maps/country-points.json' ), true )['points'];
$near   = static fn( $cc, $lat, $lon ) => abs( $points[ $cc ][0] - $lat ) < 4 && abs( $points[ $cc ][1] - $lon ) < 6;
$same( array( true, true, true, true, true, true ), array( $near( 'DE', 51, 10 ), $near( 'BR', -10, -53 ), $near( 'JP', 36, 138 ), $near( 'CY', 35, 33 ), $near( 'AU', -25, 134 ), $near( 'SG', 1.3, 103.8 ) ), 'points of countries, measured from Natural Earth' );
foreach ( $points as $cc => $p ) { if ( ! preg_match( '/^[A-Z]{2}$/', $cc ) || abs( $p[0] ) > 90 || abs( $p[1] ) > 180 ) { $same( true, false, "point of $cc" ); } }

// Tools
$GLOBALS['tools'] = array( array( 'slug' => 'cvss-calculator', 'title' => 'CVSS 4.0 and 3.1 Calculator' ), array( 'slug' => 'new-tool', 'title' => 'A new tool with a long name' ) );
$same( array( array( 'name' => 'CVSS Calculator', 'art' => 'art-cvss-calculator-e' ), array( 'name' => 'A new tool with a long name', 'art' => 'art-new-tool-e' ) ), cyberdat_scene_tools(), 'short names, the own name of any other tool' );
$c = cyberdat_section_hero_content( 'tools' ); $same( array( 'Runs in your browser', '2 free tools', 'Your investigation. Your judgment.' ), $c['facts'], 'the facts of Tools' );
// Guides
foreach ( array( array(), array( 'One' ), array( 'One', 'Two' ) ) as $names ) { $GLOBALS['guides'] = $names; $c = cyberdat_section_hero_content( 'guides' ); $same( array( 'Security Guides', array( array(), array( '1 guide' ), array( '2 guides' ) )[ count( $names ) ], array( 'guides' => $names ) ), array( $c['title'], $c['facts'], $c['data'] ), 'the guides that are out: ' . count( $names ) ); }

$source = file_get_contents( $theme . '/inc/section-hero.php' );
foreach ( glob( $theme . '/template-parts/tool-art/*.svg' ) as $file ) { $slug = basename( $file, '.svg' ); $same( array( true, true ), array( str_contains( file_get_contents( $file ), 'id="art-' . $slug . '-e"' ), str_contains( $source, "'$slug' => '" ) ), "the drawing of $slug is found and it has a short name" ); }
echo "section hero: $n checks\n";
