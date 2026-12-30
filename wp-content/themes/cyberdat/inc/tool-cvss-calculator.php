<?php
/**
 * CVSS Calculator (quick utilities, utility 2).
 *
 * Registers the renderer for the native page /tools/cvss-calculator/. The score is calculated in the browser by the
 * official code (assets/js/cvss-calculator/: cvss40.js and cvsscalc31.js, both unmodified). Only the lookup of a CVE
 * number talks to this server (inc/cvss-lookup.php), so this page alone gets connect-src 'self'
 * (inc/tool-security.php). Also builds the links from a CVSS score elsewhere on the site to the calculator.
 */
defined( 'ABSPATH' ) || exit;

require_once __DIR__ . '/cvss-lookup.php';
require_once __DIR__ . '/cvss-links.php';

const CYBERDAT_CVSS_SLUG      = 'cvss-calculator';
const CYBERDAT_CVSS_ENGINE    = '1.0.0';
const CYBERDAT_CVSS_V4_COMMIT = 'b0930b7646be5892492df16ba81cd8d8423eb49a';
const CYBERDAT_CVSS_V4_DATE   = '2026-09-17';

/** True only for the tool page that is a direct child of the /tools/ hub. */
function cyberdat_cvss_is_page( $post_id ) {
	$post = get_post( $post_id );
	if ( ! $post || 'page' !== $post->post_type || CYBERDAT_CVSS_SLUG !== $post->post_name || ! cyberdat_is_tool( $post->ID ) ) {
		return false;
	}
	$parent = $post->post_parent ? get_post( $post->post_parent ) : null;
	return $parent && 'tools' === $parent->post_name;
}

function cyberdat_cvss_renderer( $renderer, $post_id ) {
	return cyberdat_cvss_is_page( $post_id ) ? 'cyberdat_cvss_render' : $renderer;
}
add_filter( 'cyberdat/tool/renderer', 'cyberdat_cvss_renderer', 10, 2 );

function cyberdat_cvss_render( $post_id ) {
	get_template_part( 'template-parts/tools/cvss-calculator' );
}

/** Groups and metrics of both versions, with their explanations. "same" metrics take the values of their base metric. */
function cyberdat_cvss_metrics() {
	static $versions = null;
	if ( null !== $versions ) { return $versions; }
	$versions = json_decode( (string) file_get_contents( __DIR__ . '/cvss-metrics.json' ), true );
	unset( $versions['_note'] );
	foreach ( $versions as &$groups ) {
		$base = array();
		foreach ( $groups as &$group ) { foreach ( $group['parts'] as &$part ) { foreach ( $part['metrics'] as &$metric ) {
			if ( isset( $metric['same'] ) ) { $metric['values'] = array( 'X' => $metric['none'] ) + ( $metric['extra'] ?? array() ) + $base[ $metric['same'] ]; }
			$base[ $metric['key'] ] = $metric['values'];
		} unset( $metric ); } unset( $part ); } unset( $group );
	}
	return $versions;
}

function cyberdat_cvss_assets() {
	if ( ! is_singular( 'page' ) || ! cyberdat_cvss_is_page( get_queried_object_id() ) ) {
		return;
	}
	wp_enqueue_style( 'cyberdat-tools-common', get_theme_file_uri( '/assets/css/tools-common.css' ), array( 'cyberdat-tools' ), cyberdat_theme_asset_version( '/assets/css/tools-common.css' ) );
	wp_enqueue_style( 'cyberdat-cvss-calculator', get_theme_file_uri( '/assets/css/cvss-calculator.css' ), array( 'cyberdat-tools-common' ), cyberdat_theme_asset_version( '/assets/css/cvss-calculator.css' ) );
	$after = array();
	foreach ( array( 'cvss40' => 'cyberdat-cvss40', 'cvsscalc31' => 'cyberdat-cvsscalc31', 'engine' => 'cyberdat-cvss-engine', 'app' => 'cyberdat-cvss-calculator' ) as $file => $handle ) {
		$path = '/assets/js/cvss-calculator/' . $file . '.js';
		wp_enqueue_script( $handle, get_theme_file_uri( $path ), $after, cyberdat_theme_asset_version( $path ), array( 'strategy' => 'defer', 'in_footer' => true ) );
		$after = array( $handle );
	}
}
add_action( 'wp_enqueue_scripts', 'cyberdat_cvss_assets', 20 );

/** The published calculator page, or '' — then a score stays plain text. */
function cyberdat_cvss_page_url() {
	static $url = null;
	if ( null === $url ) {
		$page = get_page_by_path( 'tools/' . CYBERDAT_CVSS_SLUG );
		$url  = $page && 'publish' === $page->post_status && cyberdat_tool_ready( $page->ID ) ? (string) get_permalink( $page ) : '';
	}
	return $url;
}

/** The calculator with this vector, or '' when there is no vector it can read (versions 3.1 and 4.0). */
function cyberdat_cvss_url( $vector ) {
	return is_string( $vector ) && strlen( $vector ) <= 300 && preg_match( '~^CVSS:(?:3\.1|4\.0)(?:/[A-Z]{1,3}:[A-Za-z]{1,5}){8,32}$~D', $vector ) && '' !== cyberdat_cvss_page_url() ? cyberdat_cvss_page_url() . '#' . $vector : '';
}

/** A score as a link to the calculator, or the same text unchanged. */
function cyberdat_cvss_link( $text, $vector ) {
	$url = cyberdat_cvss_url( $vector );
	return '' === $url ? esc_html( $text ) : '<a class="cd-cvss-link" href="' . esc_url( $url ) . '" title="' . esc_attr__( 'Open this score in the CVSS Calculator', 'cyberdat' ) . '">' . esc_html( $text ) . '</a>';
}
