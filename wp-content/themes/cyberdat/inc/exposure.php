<?php
/**
 * The search for a product, a vendor or a CVE: one index and one block on the home page, on Threat Intelligence and on the page of search
 * results. The browser downloads the whole index and searches it locally; the route takes no parameters, so what a reader types cannot reach
 * the server. The index is built once for each update of the data, kept compressed, and sent as it is kept.
 */
defined( 'ABSPATH' ) || exit;

const CYBERDAT_EXPOSURE_OPTION = 'cyberdat_exposure_index';
const CYBERDAT_EXPOSURE_TEXT   = 160; // Characters of a CVE description, at most.

/** The last complete update of the Research data, '' without its tables. */
function cyberdat_exposure_revision() {
	global $wpdb;
	$p = $wpdb->prefix . 'cdra_';
	foreach ( array( 'items', 'state' ) as $table ) {
		if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $p . $table ) ) ) !== $p . $table ) { return ''; }
	}
	return (string) $wpdb->get_var( "SELECT SHA2(payload, 256) FROM {$p}state WHERE state_key = 'dashboard_v1'" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- own table name
}

/** Active NVD records, the newest first: [ rows, ratings ] as in the index, null when the database did not answer. */
function cyberdat_exposure_nvd() {
	global $wpdb;
	$found = $wpdb->get_results( "SELECT source_id, DATE(published) AS day, LEFT(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.summary')), 400) AS summary, JSON_EXTRACT(payload, '$.assessment') AS cvss FROM {$wpdb->prefix}cdra_items WHERE source = 'nvd' AND active = 1 ORDER BY published DESC, id DESC LIMIT 12000", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- own table name
	if ( ! is_array( $found ) || $wpdb->last_error ) { return null; }
	$rows    = array();
	$ratings = array();
	foreach ( $found as $row ) {
		if ( ! cyberdat_nvd_id( $row['source_id'] ) ) { continue; }
		$cvss   = json_decode( $row['cvss'] ?? 'null', true );
		$rating = -1;
		if ( is_numeric( $cvss['score'] ?? null ) && is_string( $cvss['version'] ?? null ) ) {
			// A vector the calculator cannot open (versions 2.0 and 3.0) is left out: that score stays plain text, as everywhere.
			$vector = '' !== cyberdat_cvss_url( $cvss['vector'] ?? '' ) ? $cvss['vector'] : '';
			$rating = $ratings[ $cvss['score'] . '|' . $cvss['version'] . '|' . $vector ] ??= count( $ratings );
		}
		$rows[] = array( $row['source_id'], cyberdat_signal_cut( (string) $row['summary'], CYBERDAT_EXPOSURE_TEXT ), $row['day'], $rating );
	}
	return array( $rows, array_map( static function ( $key ) { [ $score, $version, $vector ] = explode( '|', $key, 3 ); return array( number_format( (float) $score, 1 ), $version, $vector ); }, array_keys( $ratings ) ) );
}

/**
 * kev: [vendor, product, name, cve, date added, ransomware 0|1]; stories: [title, url, date, guide 0|1]; advisories: [title, url, date];
 * nvd: [cve, text, date, number in ratings or -1]; ratings: [score, CVSS version, vector for the calculator or ''].
 * Null when the tables are there and the database did not answer.
 */
function cyberdat_exposure_index() {
	$view    = cyberdat_kev_view();
	$catalog = $view['cache']['catalog'] ?? array();
	$nvd     = '' === cyberdat_exposure_revision() ? array( array(), array() ) : cyberdat_exposure_nvd();
	if ( null === $nvd ) { return null; }
	$index = array( 'catalog' => $catalog['catalogVersion'] ?? null, 'stale' => 'Fresh' !== $view['status'], 'kev' => array(), 'stories' => array(), 'advisories' => array(), 'nvd' => $nvd[0], 'ratings' => $nvd[1] );
	foreach ( $catalog['vulnerabilities'] ?? array() as $row ) {
		$index['kev'][] = array( $row['vendorProject'], $row['product'], $row['vulnerabilityName'], $row['cveID'], $row['dateAdded'], 'Known' === $row['knownRansomwareCampaignUse'] ? 1 : 0 );
	}
	foreach ( array( cyberdat_stories( 100 ), cyberdat_guides() ) as $guide => $stories ) {
		foreach ( $stories as $story ) {
			$index['stories'][] = array( html_entity_decode( get_the_title( $story ), ENT_QUOTES, 'UTF-8' ), get_permalink( $story ), get_the_date( 'Y-m-d', $story ), $guide );
		}
	}
	foreach ( cyberdat_home_projection()['feed'] ?? array() as $item ) {
		if ( 'advisory' === ( $item['kind'] ?? '' ) && preg_match( '~^https://~i', $item['url'] ?? '' ) ) {
			$index['advisories'][] = array( $item['title'], $item['url'], substr( $item['published'], 0, 10 ) );
		}
	}
	return $index;
}

/** What the kept index was built from. Cheap: it is asked for on every download. */
function cyberdat_exposure_key() {
	global $wpdb;
	$data = cyberdat_exposure_revision();
	if ( '' === $data ) { // The KEV copy of a site without the Research plugin.
		$view = cyberdat_kev_view();
		$data = array( $view['status'], $view['cache']['fetched_at'] ?? 0, $view['cache']['catalog']['catalogVersion'] ?? '' );
	}
	$posts = $wpdb->get_row( "SELECT COUNT(*), MAX(post_modified_gmt) FROM {$wpdb->posts} WHERE post_status = 'publish' AND post_type IN ('post', 'ai_news')", ARRAY_N );
	return hash( 'sha256', wp_json_encode( array( wp_get_theme()->get( 'Version' ), home_url(), cyberdat_cvss_page_url(), $data, $posts ) ) );
}

/** The kept index { key, tag, time, body: base64 of gzip }, built when the data changed. One request builds, the others wait for it. */
function cyberdat_exposure_kept() {
	global $wpdb;
	$key  = cyberdat_exposure_key();
	$kept = get_option( CYBERDAT_EXPOSURE_OPTION );
	if ( is_array( $kept ) && $key === ( $kept['key'] ?? '' ) ) { return $kept; }
	$lock = 'cyberdat_index_' . substr( md5( DB_NAME . $wpdb->prefix ), 0, 12 );
	if ( '1' !== (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 15)', $lock ) ) ) { return is_array( $kept ) ? $kept : null; }
	try {
		wp_cache_delete( CYBERDAT_EXPOSURE_OPTION, 'options' );
		wp_cache_delete( 'notoptions', 'options' );
		$kept = get_option( CYBERDAT_EXPOSURE_OPTION );
		if ( is_array( $kept ) && $key === ( $kept['key'] ?? '' ) ) { return $kept; }
		$index = cyberdat_exposure_index();
		$body  = $index ? wp_json_encode( $index, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) : false;
		if ( ! $body ) { return is_array( $kept ) ? $kept : null; }
		$kept = array( 'key' => $key, 'tag' => substr( hash( 'sha256', $body ), 0, 32 ), 'time' => time(), 'body' => base64_encode( gzencode( $body, 9 ) ) );
		update_option( CYBERDAT_EXPOSURE_OPTION, $kept, false );
		return $kept;
	} finally {
		$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
	}
}

function cyberdat_exposure_route() {
	register_rest_route( 'cyberdat/v1', '/exposure', array(
		'methods' => 'GET',
		'permission_callback' => 'cyberdat_home_preview_allowed',
		'callback' => static function ( $request ) {
			$kept = cyberdat_exposure_kept();
			if ( ! $kept ) { return new WP_Error( 'index_unavailable', 'The index is unavailable right now.', array( 'status' => 503 ) ); }
			$same     = in_array( $kept['tag'], preg_split( '~[\s,]*(?:W/)?"[\s,]*~', (string) $request->get_header( 'if_none_match' ) ), true );
			$response = new WP_REST_Response( $same ? null : $kept['body'], $same ? 304 : 200 );
			$response->header( 'Cache-Control', 'private, max-age=600' );
			$response->header( 'ETag', 'W/"' . $kept['tag'] . '"' );
			$response->header( 'Last-Modified', gmdate( 'D, d M Y H:i:s', $kept['time'] ) . ' GMT' ); // The browser sees here how old our copy is.
			$response->header( 'Vary', 'Accept-Encoding' );
			$response->header( 'X-Robots-Tag', 'noindex, nofollow' );
			return $response;
		},
	) );
}
add_action( 'rest_api_init', 'cyberdat_exposure_route' );

/** The kept bytes go out as they are: already compressed, whatever the web server does with JSON. */
add_filter( 'rest_pre_serve_request', static function ( $served, $response, $request, $server ) {
	if ( $served || '/cyberdat/v1/exposure' !== $request->get_route() || 200 !== $response->get_status() || ! is_string( $response->get_data() ) ) { return $served; }
	$body = base64_decode( $response->get_data() );
	if ( preg_match( '~\bgzip\b(?!\s*;\s*q=0(?:\.0*)?\s*(?:,|$))~i', $_SERVER['HTTP_ACCEPT_ENCODING'] ?? '' ) ) {
		ini_set( 'zlib.output_compression', '0' ); // Never compressed twice.
		$server->send_header( 'Content-Encoding', 'gzip' );
	} else {
		$body = gzdecode( $body );
	}
	if ( 'HEAD' !== $request->get_method() ) { echo $body; } // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON
	return true;
}, 10, 4 );

/** The place of the block on this page: 'home', 'intelligence', 'search' or ''. On later pages of the results there are only articles. */
function cyberdat_exposure_place() {
	if ( cyberdat_design_is_home() ) { return 'home'; }
	if ( cyberdat_is_intelligence_page() ) { return 'intelligence'; }
	return is_search() && ! is_paged() && cyberdat_home_preview_allowed() ? 'search' : '';
}
