<?php
/**
 * The live list of official records: "Live wire" on News and the feed of the home page. One list, one route, one script.
 * Every row is a stored record of the Research projection; nothing is made up, and its time is the time of the source.
 */
defined( 'ABSPATH' ) || exit;
require_once __DIR__ . '/live-feed-cache.php';

/** A source that names only a day (CISA KEV) stores midnight: such a row shows its date and never "3 h ago". */
function cyberdat_feed_time( $time, $dated, $now ) {
	$age = $now - $time;
	if ( $dated || $age < 0 || $age >= DAY_IN_SECONDS ) { return gmdate( 'M j', $time ); }
	if ( $age < MINUTE_IN_SECONDS ) { return __( 'just now', 'cyberdat' ); }
	/* translators: %d: minutes. */
	if ( $age < HOUR_IN_SECONDS ) { return sprintf( __( '%d min ago', 'cyberdat' ), intdiv( $age, MINUTE_IN_SECONDS ) ); }
	/* translators: %d: hours. */
	return sprintf( __( '%d h ago', 'cyberdat' ), intdiv( $age, HOUR_IN_SECONDS ) );
}

/**
 * The newest records, newest first. A CVE needs a product and what the flaw is good for, an advisory its title; a record with
 * neither is left out (cyberdat_signal_text), so a bare CVE number is never a headline.
 * Row: id, tone (exploited, cve, advisory), source, title, text, url, time (UTC seconds), dated.
 */
function cyberdat_live_feed( $count = 20 ) {
	$data  = cyberdat_home_projection();
	$names = function_exists( 'cdra_sources' ) ? cdra_sources() : array();
	$cache = cyberdat_live_feed_cache();
	$items = $data['feed'] ?? array();
	if ( $cache ) { $items = array_merge( array_values( array_filter( $items, static fn( $item ) => 'nvd' !== ( $item['source'] ?? '' ) ) ), $cache['items'] ); }
	$generated = $data['generated_at'] ?? $cache['generated_at'] ?? 0;
	$rows  = array();
	foreach ( $items as $item ) {
		$stamp = (string) ( $item['published'] ?? '' );
		$time  = strtotime( $stamp . ' UTC' );
		if ( ! $time || $time > $generated || empty( $item['title'] ) || ! preg_match( '~^https://~i', $item['url'] ?? '' ) ) { continue; }
		$text = cyberdat_signal_text( $item );
		if ( ! $text ) { continue; }
		$source = (string) $item['source'];
		$listed = 'kev' === $source || ! empty( $item['kev'] );
		$label  = 'nvd' === $source ? 'NVD' : ( $names[ $source ]['name'] ?? __( 'Advisory', 'cyberdat' ) );
		if ( 'nvd' === $source && in_array( $item['severity'] ?? '', array( 'Critical', 'High' ), true ) ) { $label .= ' · ' . $item['severity']; }
		$cves = is_array( $item['cve_ids'] ?? null ) ? $item['cve_ids'] : array();
		if ( preg_match( '/^CVE-\d{4}-\d{4,}$/D', (string) ( $item['id'] ?? '' ) ) ) { $cves[] = $item['id']; }
		$rows[] = array(
			'_cves' => array_unique( array_map( 'strtoupper', array_filter( $cves, 'is_string' ) ) ), '_source' => $source,
			'id' => $source . ':' . ( $item['id'] ?? md5( $item['url'] . $text[0] ) ), 'tone' => $listed ? 'exploited' : ( 'nvd' === $source ? 'cve' : 'advisory' ),
			'source' => $label, 'title' => $text[0], 'text' => '' === $text[1] ? '' : rtrim( $text[1], ' .!?' ) . '.', 'url' => $item['url'], 'time' => $time, 'dated' => '00:00:00' === substr( $stamp, 11, 8 ) || strlen( $stamp ) < 12,
		);
	}
	usort( $rows, static function ( $a, $b ) { return ( $b['time'] <=> $a['time'] ) ?: strcmp( $a['id'], $b['id'] ); } );
	// Prefer a usable KEV row even when NVD describes the same CVE more recently.
	$kev = array();
	foreach ( $rows as $row ) { if ( 'kev' === $row['_source'] ) { $kev = array_merge( $kev, $row['_cves'] ); } }
	$seen = array(); $texts = array(); $nvd = array(); $other = array();
	foreach ( $rows as $row ) {
		if ( 'kev' !== $row['_source'] && array_intersect( $row['_cves'], $kev ) ) { continue; }
		if ( array_intersect( $row['_cves'], $seen ) ) { continue; }
		$key = $row['title'] . '|' . $row['text'];
		if ( ! $row['_cves'] && isset( $texts[ $key ] ) ) { continue; }
		$texts[ $key ] = true; $seen = array_merge( $seen, $row['_cves'] );
		$source = $row['_source']; unset( $row['_cves'], $row['_source'] );
		if ( 'nvd' === $source ) { $nvd[] = $row; } else { $other[] = $row; }
	}
	$out = array_merge( array_slice( $nvd, 0, 12 ), array_slice( $other, 0, 8 ) );
	$spare = array_merge( array_slice( $nvd, 12 ), array_slice( $other, 8 ) );
	$order = static fn( $a, $b ) => ( $b['time'] <=> $a['time'] ) ?: strcmp( $a['id'], $b['id'] );
	usort( $spare, $order );
	$out = array_merge( $out, array_slice( $spare, 0, max( 0, 20 - count( $out ) ) ) );
	usort( $out, $order );
	return array_slice( $out, 0, max( 0, min( 20, (int) $count ) ) );
}

/** The list for a page, or null where the closed Research data may not be shown or is missing. */
function cyberdat_live_feed_rows() {
	return cyberdat_home_preview_allowed() ? ( cyberdat_live_feed() ?: null ) : null;
}

/** "updating" only while the source data really is: Research renews NVD every two hours. */
function cyberdat_live_feed_fresh() {
	$data = cyberdat_home_projection();
	$cache = cyberdat_live_feed_cache();
	return $data && time() - (int) $data['generated_at'] <= 4 * HOUR_IN_SECONDS && ( ! $cache || ( ( $data['_revision'] ?? '' ) === $cache['revision'] && $data['generated_at'] === $cache['generated_at'] ) );
}

/** $visible rows are seen at once; the rest waits below them, and without JavaScript the box scrolls. */
function cyberdat_live_feed_list( $rows, $visible, $label ) {
	printf( '<ol class="cd-live" data-live-feed data-endpoint="%s" data-visible="%d" aria-label="%s">', esc_url( rest_url( 'cyberdat/v1/signals' ) ), (int) $visible, esc_attr( $label ) );
	foreach ( $rows as $row ) {
		printf(
			'<li class="cd-live__row is-%1$s" data-id="%2$s"><a href="%3$s" rel="noopener noreferrer"><i class="cd-live__dot" aria-hidden="true"></i><span class="cd-live__text"><b>%4$s</b>%5$s</span><time datetime="%6$s" data-time="%7$d"%8$s>%9$s</time><small>%10$s</small></a></li>',
			esc_attr( $row['tone'] ), esc_attr( $row['id'] ), esc_url( $row['url'] ), esc_html( $row['title'] ), '' === $row['text'] ? '' : ' <span>' . esc_html( $row['text'] ) . '</span>',
			esc_attr( gmdate( $row['dated'] ? 'Y-m-d' : DATE_W3C, $row['time'] ) ), (int) $row['time'], $row['dated'] ? ' data-dated' : '', esc_html( cyberdat_feed_time( $row['time'], $row['dated'], time() ) ), esc_html( $row['source'] )
		);
	}
	echo '</ol>';
}

/** The same list for a page that is already open; the permission is that of the home preview and of /exposure. */
add_action( 'rest_api_init', static function () {
	register_rest_route( 'cyberdat/v1', '/signals', array(
		'methods' => 'GET',
		'permission_callback' => 'cyberdat_home_preview_allowed',
		'callback' => static function () {
			$response = new WP_REST_Response( array( 'items' => cyberdat_live_feed(), 'fresh' => cyberdat_live_feed_fresh() ), 200 );
			$response->header( 'Cache-Control', 'private, no-store' );
			$response->header( 'X-Robots-Tag', 'noindex, nofollow' );
			return $response;
		},
	) );
} );

function cyberdat_live_feed_assets() {
	cyberdat_design_style( 'cyberdat-live-feed', '/assets/css/live-feed.css', array( 'cyberdat-design' ) );
	cyberdat_design_script( 'cyberdat-live-feed', '/assets/js/live-feed.js' );
}
