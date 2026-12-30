<?php
/** CVSS Calculator server side against narrow doubles: page, CSP, lookup of a CVE, links of scores. No WordPress, database or HTTP. */
define( 'ABSPATH', __DIR__ . '/' );
define( 'DB_NAME', 'fixture' ); define( 'DAY_IN_SECONDS', 86400 ); define( 'HOUR_IN_SECONDS', 3600 ); define( 'ARRAY_A', 'ARRAY_A' );
foreach ( array( 'filters' => array(), 'posts' => array(), 'queried' => 0, 'styles' => array(), 'scripts' => array(), 'transients' => array(), 'lives' => array(), 'options' => array(), 'asked' => array(), 'web' => array(), 'routes' => array(), 'page' => null ) as $name => $value ) { $GLOBALS[ $name ] = $value; }
function add_action( $hook, $fn, $priority = 10, $args = 1 ) {}
function add_filter( $hook, $fn, $priority = 10, $args = 1 ) { $GLOBALS['filters'][ $hook ][] = $fn; }
function apply_filters( $hook, $value, ...$args ) { foreach ( $GLOBALS['filters'][ $hook ] ?? array() as $fn ) { $value = $fn( $value, ...$args ); } return $value; }
function did_action( $hook ) { return 0; }
function get_post( $id ) { return $GLOBALS['posts'][ $id ] ?? null; }
function is_singular( $type = '' ) { return true; }
function in_the_loop() { return true; }
function is_main_query() { return true; }
function get_queried_object_id() { return $GLOBALS['queried']; }
function __( $s, $d = null ) { return $s; }
function esc_html( $s ) { return htmlspecialchars( (string) $s, ENT_QUOTES, 'UTF-8' ); }
function esc_attr( $s ) { return esc_html( $s ); }
function esc_url( $s ) { return esc_html( $s ); }
function esc_html_e( $s, $d = null ) { echo esc_html( $s ); }
function esc_html__( $s, $d = null ) { return esc_html( $s ); }
function esc_attr__( $s, $d = null ) { return esc_attr( $s ); }
function checked( $a, $b ) { echo (string) $a === (string) $b ? ' checked="checked"' : ''; }
function rest_url( $p ) { return 'https://site.example/wp-json/' . $p; }
function get_theme_file_uri( $p ) { return 'https://site.example/theme' . $p; }
function cyberdat_theme_asset_version( $p ) { return '1'; }
function wp_enqueue_style( $h, ...$a ) { $GLOBALS['styles'][] = $h; }
function wp_enqueue_script( $h, $src, $deps = array(), $ver = false, $args = array() ) { $GLOBALS['scripts'][ $h ] = $deps; }
function get_template_part( $slug ) { require __DIR__ . '/../wp-content/themes/cyberdat/' . $slug . '.php'; }
function cyberdat_is_tool( $id ) { return ! empty( $GLOBALS['posts'][ $id ]->tool ); }
function cyberdat_tool_ready( $id ) { return true; }
function get_page_by_path( $path ) { return 'tools/cvss-calculator' === $path ? $GLOBALS['posts'][2] : null; }
function get_permalink( $p ) { return 'https://site.example/tools/cvss-calculator/'; }
function wp_check_invalid_utf8( $s, $strip = false ) { return mb_check_encoding( $s, 'UTF-8' ) ? $s : ''; }
function wp_strip_all_tags( $s ) { return trim( strip_tags( $s ) ); }
function wp_salt( $s ) { return 'fixture-salt'; }
function get_transient( $k ) { return $GLOBALS['transients'][ $k ] ?? false; }
function set_transient( $k, $v, $t ) { $GLOBALS['transients'][ $k ] = $v; $GLOBALS['lives'][ $k ] = $t; }
function wp_cache_delete( ...$a ) {}
function get_option( $k ) { return $GLOBALS['options'][ $k ] ?? false; }
function update_option( $k, $v, $a = null ) { $GLOBALS['options'][ $k ] = $v; }
function is_wp_error( $r ) { return 'error' === $r; }
function wp_remote_retrieve_response_code( $r ) { return $r['code']; }
function wp_remote_retrieve_body( $r ) { return $r['body']; }
function wp_safe_remote_get( $url, $args ) { $GLOBALS['asked'][] = array( $url, $args ); return $GLOBALS['web'][ parse_url( $url, PHP_URL_HOST ) ] ?? 'error'; }
function register_rest_route( $ns, $path, $args ) { $GLOBALS['routes'][ $ns . $path ] = $args; }
class WP_REST_Response { public $data; public $status; public $headers = array(); function __construct( $d, $s ) { $this->data = $d; $this->status = $s; } function header( $k, $v ) { $this->headers[ $k ] = $v; } }
class Fixture_DB {
	public $prefix = 'wp_'; public $table = false; public $items = array(); public $locks = array(); public $free = true;
	function prepare( $sql, ...$a ) { return vsprintf( str_replace( '%s', "'%s'", $sql ), $a ); }
	function esc_like( $s ) { return $s; }
	function get_var( $sql ) {
		if ( str_starts_with( $sql, 'SHOW TABLES' ) ) { return $this->table ? 'wp_cdra_items' : null; }
		if ( str_starts_with( $sql, 'SELECT GET_LOCK' ) ) { $this->locks[] = 'got'; return $this->free ? '1' : '0'; }
	}
	function get_row( $sql, $as ) { foreach ( $this->items as $cve => $payload ) { if ( str_contains( $sql, hash( 'sha256', $cve ) ) ) { return array( 'payload' => json_encode( $payload ), 'last_seen' => '2026-12-29 10:00:00' ); } } return null; }
	function query( $sql ) { if ( str_starts_with( $sql, 'SELECT RELEASE_LOCK' ) ) { $this->locks[] = 'released'; } }
}
$wpdb = new Fixture_DB();
require __DIR__ . '/../wp-content/themes/cyberdat/inc/tool-security.php';
require __DIR__ . '/../wp-content/themes/cyberdat/inc/tool-cvss-calculator.php';
function check( $ok, $label ) { if ( ! $ok ) { throw new RuntimeException( 'FAIL: ' . $label ); } echo 'PASS: ' . $label . "\n"; }
foreach ( array( 1 => array( 'tools', 0, false ), 2 => array( 'cvss-calculator', 1, true ), 3 => array( 'cvss-calculator', 0, true ), 4 => array( 'log-anonymizer', 1, true ), 5 => array( 'cvss-calculator', 1, false ) ) as $id => $p ) {
	$GLOBALS['posts'][ $id ] = (object) array( 'ID' => $id, 'post_type' => 'page', 'post_status' => 'publish', 'post_name' => $p[0], 'post_parent' => $p[1], 'tool' => $p[2] );
}

// The page.
check( 'cyberdat_cvss_render' === apply_filters( 'cyberdat/tool/renderer', null, 2 ), 'renderer registered for /tools/cvss-calculator/' );
foreach ( array( 3 => 'outside the hub', 4 => 'for another tool', 5 => 'without the Tool template', 99 => 'for a missing page' ) as $id => $why ) { check( null === apply_filters( 'cyberdat/tool/renderer', null, $id ), 'no renderer ' . $why ); }
foreach ( array( 2 => "'self'", 3 => "'none'", 4 => "'none'", 5 => "'none'", 99 => "'none'" ) as $id => $want ) { $GLOBALS['queried'] = $id; check( str_contains( cyberdat_tool_csp_policy(), 'connect-src ' . $want . ';' ), 'connect-src ' . $want . ' for page ' . $id ); }
$GLOBALS['queried'] = 4; cyberdat_cvss_assets(); check( array() === $GLOBALS['scripts'], 'no calculator script on another tool page' );
$GLOBALS['queried'] = 2; cyberdat_cvss_assets(); check( array_keys( $GLOBALS['scripts'] ) === array( 'cyberdat-cvss40', 'cyberdat-cvsscalc31', 'cyberdat-cvss-engine', 'cyberdat-cvss-calculator' ), 'official code first, then the engine, then the page' );
ob_start(); cyberdat_cvss_render( 2 ); $html = ob_get_clean();
foreach ( array( 'What is a CVSS score?', 'CVSS severity levels', 'CVSS 4.0 and CVSS 3.1: what is different?', 'What a CVSS score does not tell you', 'only its number goes to our server', 'its number is sent to our server', 'CVSS is owned by FIRST.Org, Inc. (FIRST) and used by permission', 'Red Hat, and contributors, BSD 2-Clause License', 'BSD 3-Clause License', 'not endorsed or certified by the NVD', '4.0 – 6.9' ) as $text ) { check( str_contains( $html, esc_html( $text ) ), 'on the page: ' . $text ); }
check( ! preg_match( '/[\x{0400}-\x{04FF}]/u', $html ) && ! preg_match( '/<(?:img|iframe|script|link)\b|\son[a-z]+=|action=|method=/i', $html ), 'English only, nothing loaded by itself, no form posts to WordPress' );
libxml_use_internal_errors( true ); $doc = new DOMDocument(); $doc->loadHTML( '<!doctype html><meta charset="utf-8">' . $html ); $xp = new DOMXPath( $doc ); $ids = array();
foreach ( $xp->query( '//*[@id]' ) as $n ) { $ids[] = $n->getAttribute( 'id' ); }
check( count( $ids ) === count( array_unique( $ids ) ), 'element ids are unique (' . count( $ids ) . ')' );
foreach ( array( 'for', 'aria-labelledby', 'aria-describedby' ) as $a ) { foreach ( $xp->query( '//*[@' . $a . ']' ) as $n ) { foreach ( explode( ' ', $n->getAttribute( $a ) ) as $id ) { if ( ! in_array( $id, $ids, true ) ) { check( false, "$a=$id names an element" ); } } } }
check( $xp->query( '//*[@data-cv-form="3.1"]//*[@data-cv-metric]' )->length === 22 && $xp->query( '//*[@data-cv-form="4.0"]//*[@data-cv-metric]' )->length === 32, '22 metrics of version 3.1 and 32 of version 4.0' );
check( $xp->query( '//details[@data-cv-group][@open]' )->length === 0 && $xp->query( '//div[@data-cv-group="base"]' )->length === 2, 'base metrics are open, the other groups closed' );

// The lookup.
cyberdat_cvss_routes(); $route = $GLOBALS['routes']['cyberdat/v1/cvss'];
$valid = $route['args']['cve']['validate_callback'];
check( 'GET' === $route['methods'] && $valid( 'CVE-2021-44228' ) && $valid( 'CVE-1999-0001' ), 'a CVE number is taken' );
foreach ( array( '', 'cve-2021-44228', 'CVE-2021-442', 'CVE-2021-44228 ', "CVE-2021-44228\n", 'https://example.com/CVE-2021-44228', 'CVE-2021-44228/../x', 'CVE-2021-44228&x=1', array( 'CVE-2021-44228' ), 'CVE-0021-44228', 'CVE-2021-' . str_repeat( '1', 13 ) ) as $bad ) { check( ! $valid( $bad ), 'refused: ' . json_encode( $bad ) ); }
$ask = static fn( $cve ) => ( $route['callback'] )( array( 'cve' => $cve ) );
$v31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'; $v40 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'; $v30 = str_replace( '3.1', '3.0', $v31 );
$metric = static fn( $version, $score, $vector, $source ) => compact( 'version', 'score', 'vector', 'source' ) + array( 'severity' => 'CRITICAL' );
$cna = array( 'cveMetadata' => array( 'cveId' => 'CVE-2026-20001', 'state' => 'PUBLISHED' ), 'containers' => array( 'cna' => array( 'providerMetadata' => array( 'orgId' => '00000000-0000-4000-8000-000000000000', 'shortName' => 'Example Vendor' ), 'metrics' => array( array( 'cvssV4_0' => array( 'baseScore' => 9.3, 'baseSeverity' => 'CRITICAL', 'vectorString' => $v40 ) ), array( 'other' => array() ), array( 'cvssV3_1' => array( 'baseScore' => '9.8', 'vectorString' => $v31 ) ) ) ), 'adp' => array( array( 'providerMetadata' => array( 'orgId' => '134c704f-9b21-4f2e-91b3-4a467353bcc0', 'shortName' => 'CISA-ADP' ), 'metrics' => array( array( 'cvssV3_1' => array( 'baseScore' => 9.8, 'baseSeverity' => 'CRITICAL', 'vectorString' => $v31 ) ) ) ) ) ) );
$nvd = array( 'vulnerabilities' => array( array( 'cve' => array( 'id' => 'CVE-2026-20001', 'vulnStatus' => 'Analyzed', 'sourceIdentifier' => 'psirt@example.com', 'metrics' => array( 'cvssMetricV31' => array( array( 'source' => 'nvd@nist.gov', 'cvssData' => array( 'baseScore' => 9.8, 'baseSeverity' => 'CRITICAL', 'vectorString' => $v31 ) ) ), 'cvssMetricV2' => array( array( 'source' => 'nvd@nist.gov', 'baseSeverity' => 'HIGH', 'cvssData' => array( 'baseScore' => 7.5, 'vectorString' => 'AV:N/AC:L/Au:N/C:P/I:P/A:P' ) ) ) ) ) ) ) );
$say = static function ( $c, $n ) { $GLOBALS['web'] = array_filter( array( 'raw.githubusercontent.com' => $c, 'services.nvd.nist.gov' => $n ) ); $GLOBALS['asked'] = array(); };
$ok = static fn( $data ) => array( 'code' => 200, 'body' => json_encode( $data ) );

$say( $ok( $cna ), $ok( $nvd ) ); $r = $ask( 'CVE-2026-20001' );
check( 200 === $r->status && 'found' === $r->data['status'] && 'no-store' === $r->headers['Cache-Control'], 'production without the plugins: the official records answer' );
check( array_map( static fn( $a ) => array( $a['version'], $a['score'], $a['source'], $a['role'] ), $r->data['assessments'] ) === array( array( '4.0', 9.3, 'Example Vendor', 'cna' ), array( '3.1', 9.8, 'CISA (ADP)', 'cisa' ), array( '3.1', 9.8, 'NVD (NIST)', 'nvd' ), array( '2.0', 7.5, 'NVD (NIST)', 'nvd' ) ), 'every score with its version and its source; a score that is no number is left out' );
check( array_column( $GLOBALS['asked'], 0 ) === array( 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/20xxx/CVE-2026-20001.json', 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-20001' ), 'two fixed addresses, built from the number' );
foreach ( $GLOBALS['asked'] as [ , $a ] ) { check( 0 === $a['redirection'] && true === $a['sslverify'] && $a['limit_response_size'] > 0 && $a['timeout'] <= 10 && 'CyberDat-CVSS/1.0' === $a['user-agent'], 'HTTPS checked, no redirect, bounded, no address of the site in the request' ); }
check( $wpdb->locks === array( 'got', 'released' ), 'one official lookup at a time' );
$GLOBALS['asked'] = array(); $ask( 'CVE-2026-20001' ); check( array() === $GLOBALS['asked'] && DAY_IN_SECONDS === $GLOBALS['lives']['cyberdat_cvss_CVE-2026-20001'], 'the answer is kept for a day, the second visitor asks nobody' );

$none = array( 'code' => 404, 'body' => '' ); $empty = $ok( array( 'vulnerabilities' => array() ) );
$say( $none, $empty ); check( 'no_record' === $ask( 'CVE-2026-20002' )->data['status'], 'no record is told as no record' );
$c = $cna; $c['cveMetadata']['cveId'] = 'CVE-2026-20003'; $c['containers']['cna']['metrics'] = array(); $c['containers']['adp'] = array(); $say( $ok( $c ), $empty ); check( 'no_score' === $ask( 'CVE-2026-20003' )->data['status'], 'a record without a score is told as such' );
$c['cveMetadata'] = array( 'cveId' => 'CVE-2026-20004', 'state' => 'REJECTED' ); $say( $ok( $c ), $empty ); check( 'rejected' === $ask( 'CVE-2026-20004' )->data['status'], 'a rejected number is told as such' );
$say( null, null ); $r = $ask( 'CVE-2026-20005' ); check( 'unavailable' === $r->data['status'] && array( 'CVE Program', 'NVD' ) === $r->data['silent'] && 60 === $GLOBALS['lives']['cyberdat_cvss_CVE-2026-20005'], 'silent sources are named, and asked again after a minute' );
$say( $none, null ); check( 'unavailable' === $ask( 'CVE-2026-20006' )->data['status'], 'one silent source: nothing is claimed about the record' );
$say( $ok( $cna ), $ok( $nvd ) ); check( 'unavailable' === $ask( 'CVE-2026-20007' )->data['status'], 'the record of another CVE is not taken' );

// Limits.
$GLOBALS['options'] = array(); $say( $none, $empty ); $busy = array(); for ( $i = 0; $i < 12; $i++ ) { $busy[] = $ask( 'CVE-2026-3000' . sprintf( '%02d', $i ) )->status; }
check( count( array_keys( $busy, 200 ) ) >= 10 && 429 === end( $busy ) || gmdate( 's' ) < 2, 'ten official lookups a minute, then "busy"' );
$GLOBALS['options']['cyberdat_cvss_quota'] = array( 'minute' => array( 0, 0 ), 'day' => array( gmdate( 'Y-m-d' ), 600 ) ); check( 429 === $ask( 'CVE-2026-40001' )->status, '600 official lookups a day' );
$GLOBALS['options'] = array(); $_SERVER['REMOTE_ADDR'] = '8.8.8.8'; $states = array(); for ( $i = 0; $i < 17; $i++ ) { unset( $GLOBALS['options']['cyberdat_cvss_quota'] ); $states[] = $ask( 'CVE-2026-5000' . sprintf( '%02d', $i ) )->status; }
check( 15 === count( array_keys( $states, 200 ) ) && 429 === end( $states ), 'one address: 15 official lookups in ten minutes' );
check( ! str_contains( json_encode( $GLOBALS['transients'] ) . implode( array_keys( $GLOBALS['transients'] ) ), '8.8.8.8' ), 'the address itself is not kept' );
$_SERVER['REMOTE_ADDR'] = ''; $wpdb->free = false; check( 429 === $ask( 'CVE-2026-60001' )->status, 'while another lookup runs too long: busy' ); $wpdb->free = true;

// Our own index first.
$wpdb->table = true; $wpdb->items = array( 'CVE-2026-20010' => array( 'source_id' => 'CVE-2026-20010', 'assessment' => $metric( '3.1', 9.8, $v31, 'nvd@nist.gov' ), 'assessments' => array( $metric( '3.1', 9.8, $v31, 'nvd@nist.gov' ), $metric( '4.0', 9.3, $v40, 'psirt@example.com' ) ) ) );
$say( $ok( $cna ), $ok( $nvd ) ); $r = $ask( 'CVE-2026-20010' );
check( 'cyberdat' === $r->data['from'] && array() === $GLOBALS['asked'] && 2 === count( $r->data['assessments'] ) && '2026-12-29' === $r->data['checked'], 'our own index answers first and nobody else is asked' );

// Links of scores.
$page = 'https://site.example/tools/cvss-calculator/';
check( cyberdat_cvss_link( '9.8', $v31 ) === '<a class="cd-cvss-link" href="' . $page . '#' . $v31 . '" title="Open this score in the CVSS Calculator">9.8</a>', 'a score with a vector is a link' );
foreach ( array( null, '', $v30, 'AV:N/AC:L/Au:N/C:P/I:P/A:P', $v31 . '"><script>', 'javascript:alert(1)' ) as $bad ) { check( '9.8 &lt;b&gt;' === cyberdat_cvss_link( '9.8 <b>', $bad ), 'plain text for the vector ' . json_encode( $bad ) ); }
$wpdb->items['CVE-2026-20011'] = array( 'source_id' => 'CVE-2026-20011', 'assessment' => $metric( '3.1', 9.8, str_replace( 'UI:N', 'UI:R', $v31 ), 'nvd@nist.gov' ) );
$wpdb->items['CVE-2026-20012'] = array( 'source_id' => 'CVE-2026-20012', 'assessment' => $metric( '3.0', 9.8, $v30, 'nvd@nist.gov' ) );
$a = static fn( $text, $vector ) => '<a class="cd-cvss-link" href="' . $page . '#' . $vector . '" title="Open this score in the CVSS Calculator">' . $text . '</a>';
foreach ( array(
	array( '<p>CVE-2026-20010 has a CVSS score of 9.8.</p>', '<p>CVE-2026-20010 has a ' . $a( 'CVSS score of 9.8', $v31 ) . '.</p>', 'in a sentence' ),
	array( '<h1>CVE-2026-20010</h1><p>It is rated CVSS v3.1 base score: 9.8, or CVSS 4.0 9.3.</p>', '<h1>CVE-2026-20010</h1><p>It is rated ' . $a( 'CVSS v3.1 base score: 9.8', $v31 ) . ', or ' . $a( 'CVSS 4.0 9.3', $v40 ) . '.</p>', 'both versions, the CVE named elsewhere on the page' ),
	array( '<ul><li>CVE-2026-20010: CVSS 9.8</li><li>CVE-2026-20011: CVSS 9.8</li></ul>', '<ul><li>CVE-2026-20010: ' . $a( 'CVSS 9.8', $v31 ) . '</li><li>CVE-2026-20011: ' . $a( 'CVSS 9.8', str_replace( 'UI:N', 'UI:R', $v31 ) ) . '</li></ul>', 'two CVEs, each with its own vector' ),
) as [ $in, $want, $label ] ) { check( $want === cyberdat_cvss_link_scores( $in ), 'link ' . $label ); check( strip_tags( $in ) === strip_tags( cyberdat_cvss_link_scores( $in ) ), 'the text itself is unchanged' ); }
foreach ( array(
	'a score our record does not have' => '<p>CVE-2026-20010 has a CVSS score of 9.1.</p>', 'only version 3.0' => '<p>CVE-2026-20012 has a CVSS score of 9.8.</p>', 'an unknown CVE' => '<p>CVE-2026-29999 has a CVSS score of 9.8.</p>', 'no CVE at all' => '<p>A CVSS score of 9.8 is critical.</p>',
	'two different vectors and no CVE beside the score' => '<p>CVE-2026-20010 and CVE-2026-20011.</p><p>Both have a CVSS score of 9.8.</p>', 'another version' => '<p>CVE-2026-20010 has a CVSS 4.0 score of 9.8.</p>', 'the version alone' => '<p>CVE-2026-20010 is rated with CVSS 3.1.</p>',
	'a version number of a product' => '<p>CVE-2026-20010 has a high CVSS score, update to 9.8.1.</p>', 'a text that is a link already' => '<p>CVE-2026-20010: <a href="https://example.com/">CVSS score of 9.8</a></p>', 'code' => '<p>CVE-2026-20010 <code>CVSS 9.8</code></p>', 'a heading' => '<h2>CVE-2026-20010: CVSS 9.8</h2>', 'an attribute' => '<p title="CVSS 9.8">CVE-2026-20010</p>',
) as $label => $in ) { check( $in === cyberdat_cvss_link_scores( $in ), 'unchanged: ' . $label ); }
$wpdb->table = false; $in = '<p>CVE-2026-20010 has a CVSS score of 9.8.</p>'; check( $in === cyberdat_cvss_link_scores( $in ) && array() === $GLOBALS['asked'], 'without our index a score stays plain text and nobody is asked' );
echo "PASS: CVSS Calculator server side\n";
