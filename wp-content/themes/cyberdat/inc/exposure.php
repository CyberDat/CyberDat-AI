<?php
/**
 * "Am I affected?": the browser downloads the whole index and searches it locally. The route takes no parameters, so
 * what a reader types cannot reach the server.
 */
defined( 'ABSPATH' ) || exit;

/** kev: [vendor, product, name, cve, date added, ransomware 0|1]; stories and advisories: [title, url, date]. */
function cyberdat_exposure_index() {
	$view    = cyberdat_kev_view();
	$catalog = $view['cache']['catalog'] ?? array();
	$index   = array( 'catalog' => $catalog['catalogVersion'] ?? null, 'stale' => 'Fresh' !== $view['status'], 'kev' => array(), 'stories' => array(), 'advisories' => array() );
	foreach ( $catalog['vulnerabilities'] ?? array() as $row ) {
		$index['kev'][] = array( $row['vendorProject'], $row['product'], $row['vulnerabilityName'], $row['cveID'], $row['dateAdded'], 'Known' === $row['knownRansomwareCampaignUse'] ? 1 : 0 );
	}
	foreach ( cyberdat_stories( 100 ) as $story ) {
		$index['stories'][] = array( html_entity_decode( get_the_title( $story ), ENT_QUOTES, 'UTF-8' ), get_permalink( $story ), get_the_date( 'Y-m-d', $story ) );
	}
	foreach ( cyberdat_home_projection()['feed'] ?? array() as $item ) {
		if ( 'advisory' === ( $item['kind'] ?? '' ) && preg_match( '~^https://~i', $item['url'] ?? '' ) ) {
			$index['advisories'][] = array( $item['title'], $item['url'], substr( $item['published'], 0, 10 ) );
		}
	}
	return $index;
}

function cyberdat_exposure_route() {
	register_rest_route( 'cyberdat/v1', '/exposure', array(
		'methods' => 'GET',
		'permission_callback' => 'cyberdat_home_preview_allowed',
		'callback' => static function () {
			$response = new WP_REST_Response( cyberdat_exposure_index(), 200 );
			$response->header( 'Cache-Control', 'private, max-age=600' );
			$response->header( 'X-Robots-Tag', 'noindex, nofollow' );
			return $response;
		},
	) );
}
add_action( 'rest_api_init', 'cyberdat_exposure_route' );
