<?php
/**
 * What a visitor without a login never gets: anything from the server of another company, and the login names of the editors.
 * The author everywhere is the editorial office.
 */
defined( 'ABSPATH' ) || exit;

const CYBERDAT_BYLINE = 'CyberDat Editorial';

/** The emoji helper loads pictures from s.w.org; every system of today draws emoji itself. In wp-admin it stays. */
add_action( 'init', static function () {
	if ( is_admin() ) { return; }
	remove_action( 'wp_head', 'print_emoji_detection_script', 7 );
	remove_action( 'wp_print_styles', 'print_emoji_styles' );
	remove_action( 'wp_enqueue_scripts', 'wp_enqueue_emoji_styles' );
	remove_action( 'embed_head', 'print_emoji_detection_script' );
	remove_action( 'enqueue_embed_scripts', 'wp_enqueue_emoji_styles' );
	remove_filter( 'the_content_feed', 'wp_staticize_emoji' );
	remove_filter( 'comment_text_rss', 'wp_staticize_emoji' );
	add_filter( 'emoji_svg_url', '__return_false' );
} );

/** /author/NAME/ and /?author=1 are missing pages, decided before WordPress looks for a user or a redirect. */
add_action( 'parse_request', static function ( $wp ) {
	if ( is_user_logged_in() || ! empty( $wp->query_vars['rest_route'] ) ) { return; }
	if ( isset( $wp->query_vars['author'] ) || isset( $wp->query_vars['author_name'] ) ) {
		$wp->query_vars = array( 'error' => '404' );
		add_filter( 'redirect_canonical', '__return_false' );
	}
}, 5 );
add_filter( 'rest_endpoints', static function ( $routes ) {
	return is_user_logged_in() ? $routes : array_filter( $routes, static fn( $route ) => ! preg_match( '~^/wp/v2/users(?:/|$)~', $route ), ARRAY_FILTER_USE_KEY );
} );
add_filter( 'wp_sitemaps_add_provider', static fn( $provider, $name ) => 'users' === $name ? false : $provider, 10, 2 );
add_filter( 'rank_math/sitemap/index/entry', static fn( $entry, $type ) => 'author' === $type ? false : $entry, 10, 2 );
add_filter( 'rank_math/sitemap/author/query', static fn( $args ) => array( 'include' => array( 0 ) ) + (array) $args, 99 );

add_filter( 'the_author', static fn( $name ) => is_feed() ? CYBERDAT_BYLINE : $name, 99 );
add_filter( 'get_the_author_user_url', static fn( $url ) => is_feed() ? home_url( '/' ) : $url, 99 );
add_filter( 'oembed_response_data', static fn( $data ) => array( 'author_name' => CYBERDAT_BYLINE, 'author_url' => home_url( '/' ) ) + $data, 99 );
add_filter( 'comment_author_rss', static fn( $name ) => ! empty( $GLOBALS['comment']->user_id ) ? CYBERDAT_BYLINE : $name, 99 );
add_filter( 'rest_prepare_comment', static function ( $response, $comment ) {
	if ( $comment->user_id && ! is_user_logged_in() ) { $response->data = array_merge( $response->data, array( 'author_name' => CYBERDAT_BYLINE, 'author_url' => '', 'author_avatar_urls' => array() ) ); }
	return $response;
}, 99, 2 );

/** Schema of Rank Math: no person, the organization is the author. */
function cyberdat_schema_author( $data ) {
	if ( ! is_array( $data ) ) { return $data; }
	$house = array( '@type' => 'Organization', '@id' => $data['publisher']['@id'] ?? home_url( '/#organization' ), 'name' => 'CyberDat', 'url' => home_url( '/' ) );
	unset( $data['ProfilePage'] );
	$walk = static function ( $node ) use ( &$walk, $house ) {
		foreach ( $node as $key => $value ) {
			if ( ! is_array( $value ) ) { continue; }
			$node[ $key ] = 'author' === $key ? $house : $walk( $value );
		}
		if ( in_array( 'Person', (array) ( $node['@type'] ?? array() ), true ) ) { $node = array_intersect_key( $node, array( '@id' => 1, 'logo' => 1 ) ) + $house; }
		return $node;
	};
	return $walk( $data );
}
add_filter( 'rank_math/json_ld', 'cyberdat_schema_author', 999 );
add_filter( 'rank_math/opengraph/slack_enhanced_data', static function ( $data ) { // "Written by" in the preview of a link.
	$name = is_singular() ? get_the_author_meta( 'display_name', get_post_field( 'post_author', get_queried_object_id() ) ) : '';
	return array_map( static fn( $value ) => '' !== $name && $value === $name ? CYBERDAT_BYLINE : $value, (array) $data );
}, 99 );
add_filter( 'rank_math/opengraph/facebook/article_author', '__return_false', 99 );
add_filter( 'rank_math/opengraph/twitter/twitter_creator', '__return_false', 99 );

/**
 * The limits of the contact form and of the CVE search keep a keyed hash of an address for ten minutes. WordPress deletes expired
 * values once a day, which is too late for that: one event deletes them when the first of them is over.
 */
function cyberdat_forget_at( $time ) {
	if ( ! wp_next_scheduled( 'cyberdat_forget_visitors' ) ) { wp_schedule_single_event( $time, 'cyberdat_forget_visitors' ); }
}
add_action( 'cyberdat_forget_visitors', static function () {
	global $wpdb;
	$own = $wpdb->get_results( $wpdb->prepare( "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_timeout_cyberdat_contact_v_' ) . '%', $wpdb->esc_like( '_transient_timeout_cyberdat_cvss_v_' ) . '%' ) );
	$next = 0;
	foreach ( $own as $row ) {
		if ( (int) $row->option_value <= time() ) { delete_transient( substr( $row->option_name, strlen( '_transient_timeout_' ) ) ); }
		elseif ( ! $next || (int) $row->option_value < $next ) { $next = (int) $row->option_value; }
	}
	if ( $next ) { cyberdat_forget_at( $next ); }
} );
