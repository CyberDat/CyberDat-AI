<?php
/**
 * Redesign 1.0: styles, reusable components, home signals and the in-browser exposure index.
 * The only hook into the older bootstrap is one require in functions.php; inc/assets.php is not changed.
 */
defined( 'ABSPATH' ) || exit;

require_once __DIR__ . '/components.php';
require_once __DIR__ . '/article.php';
require_once __DIR__ . '/home-signals.php';
require_once __DIR__ . '/exposure.php';
require_once __DIR__ . '/tool-previews.php';
require_once __DIR__ . '/site-links.php';
require_once __DIR__ . '/sections.php';
require_once __DIR__ . '/translate.php';
require_once __DIR__ . '/ai-news.php';
require_once __DIR__ . '/live-feed.php';
require_once __DIR__ . '/news.php';
require_once __DIR__ . '/section-hero.php';
require_once __DIR__ . '/records.php';

function cyberdat_design_is_home() {
	return is_front_page() && cyberdat_home_preview_allowed();
}

function cyberdat_design_style( $handle, $path, $deps = array() ) {
	wp_enqueue_style( $handle, get_theme_file_uri( $path ), $deps, cyberdat_theme_asset_version( $path ) );
}

function cyberdat_design_script( $handle, $path ) {
	wp_enqueue_script( $handle, get_theme_file_uri( $path ), array(), cyberdat_theme_asset_version( $path ), array( 'strategy' => 'defer', 'in_footer' => true ) );
}

/** Every post uses the stylesheet of the approved C2 article (the content plugin's theme module brings the file). */
function cyberdat_design_assets() {
	if ( is_singular( 'post' ) ) { cyberdat_design_style( 'cyberdat-article-v3', '/assets/css/article-v3.css', array( 'cyberdat-main' ) ); }
	cyberdat_design_style( 'cyberdat-design', '/assets/css/design.css', array( 'cyberdat-main' ) );
	$home = cyberdat_design_is_home();
	if ( $home ) {
		// Same handle, new file: the Threat Pulse style depends on it and keeps its place in the order.
		wp_deregister_style( 'cyberdat-home-prototype' );
		cyberdat_design_style( 'cyberdat-home-prototype', '/assets/css/home.css', array( 'cyberdat-design' ) );
		cyberdat_design_style( 'cyberdat-home-pulse', '/assets/css/home-pulse.css', array( 'cyberdat-threat-pulse' ) );
		// The full dashboard and its map live on /threat-intelligence/ only.
		wp_dequeue_style( 'cyberdat-threat-geo' );
		wp_dequeue_style( 'cyberdat-threat-dashboard' );
		cyberdat_design_script( 'cyberdat-exposure', '/assets/js/exposure.js' );
		cyberdat_live_feed_assets();
	}
	if ( $home || is_page_template( 'page-templates/tools.php' ) ) {
		cyberdat_design_style( 'cyberdat-tool-card', '/assets/css/tool-card.css', array( 'cyberdat-design' ) );
		cyberdat_design_script( 'cyberdat-in-view', '/assets/js/in-view.js' );
	}
}
add_action( 'wp_enqueue_scripts', 'cyberdat_design_assets', 30 );

/** The module sets this class for document/3 to /5 only; a group story (document/6) gets the same page. */
function cyberdat_design_body_class( $classes ) {
	if ( is_singular( 'post' ) && ! in_array( 'c2-article-v3', $classes, true ) && function_exists( 'cyberdat_article_v3_data' ) && null !== cyberdat_article_v3_data() ) { $classes[] = 'c2-article-v3'; }
	return $classes;
}
add_filter( 'body_class', 'cyberdat_design_body_class', 20 );

/** Home and hub without the emoji helper, as on the tool pages: it delays the first paint and may load from a third-party CDN. */
function cyberdat_design_no_emoji_helper() {
	if ( cyberdat_design_is_home() || is_page_template( 'page-templates/tools.php' ) ) {
		remove_action( 'wp_head', 'print_emoji_detection_script', 7 );
		remove_action( 'wp_print_styles', 'print_emoji_styles' );
		remove_action( 'wp_enqueue_scripts', 'wp_enqueue_emoji_styles' );
	}
}
add_action( 'template_redirect', 'cyberdat_design_no_emoji_helper', 20 );
