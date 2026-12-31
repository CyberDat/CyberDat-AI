<?php
/**
 * Analysis, Guides and Learning are shown when there is something to read: from three published stories on. Until then no menu,
 * list or page of the site leads there, and search engines are asked to wait. The section opens by itself.
 */
defined( 'ABSPATH' ) || exit;

const CYBERDAT_SECTION_STORIES = 3;

/** Published stories per section. A sample story does not count: it has the mark of the staging fixtures, or says SAMPLE DATA itself. */
function cyberdat_section_counts() {
	global $wpdb;
	static $known = array();
	$key = wp_cache_get_last_changed( 'posts' ) . '|' . wp_cache_get_last_changed( 'terms' );
	if ( ! isset( $known[ $key ] ) ) {
		$rows  = $wpdb->get_results( "SELECT t.slug, COUNT( DISTINCT p.ID ) AS stories FROM {$wpdb->posts} p
			JOIN {$wpdb->term_relationships} r ON r.object_id = p.ID
			JOIN {$wpdb->term_taxonomy} x ON x.term_taxonomy_id = r.term_taxonomy_id AND x.taxonomy = 'editorial_format'
			JOIN {$wpdb->terms} t ON t.term_id = x.term_id AND t.slug IN ( 'analysis', 'guides', 'learning' )
			WHERE p.post_type = 'post' AND p.post_status = 'publish' AND p.post_password = ''
			AND NOT EXISTS ( SELECT 1 FROM {$wpdb->postmeta} m WHERE m.post_id = p.ID AND m.meta_key = '_cyberdat_staging_fixture' AND m.meta_value NOT IN ( '', '0' ) )
			AND INSTR( BINARY CONCAT( p.post_title, ' ', p.post_excerpt, ' ', p.post_content ), 'SAMPLE DATA' ) = 0 GROUP BY t.slug" );
		$known = array( $key => array_map( 'intval', array_column( (array) $rows, 'stories', 'slug' ) ) );
	}
	return $known[ $key ] + array( 'analysis' => 0, 'guides' => 0, 'learning' => 0 );
}
/** Every other slug is open. */
function cyberdat_section_open( $slug ) {
	$counts = cyberdat_section_counts();
	return ! isset( $counts[ $slug ] ) || $counts[ $slug ] >= CYBERDAT_SECTION_STORIES;
}
/** @return WP_Term[] */
function cyberdat_closed_sections() {
	$terms = array();
	foreach ( array( 'analysis', 'guides', 'learning' ) as $slug ) {
		$term = cyberdat_section_open( $slug ) ? null : get_term_by( 'slug', $slug, 'editorial_format' );
		if ( $term instanceof WP_Term ) { $terms[] = $term; }
	}
	return $terms;
}

/** Every menu, however the entry was made: as a section or as an address typed in. */
add_filter( 'wp_nav_menu_objects', static function ( $items ) {
	$closed = array();
	foreach ( array( 'analysis', 'guides', 'learning' ) as $slug ) {
		if ( ! cyberdat_section_open( $slug ) ) { $closed[ cyberdat_link_key( home_url( '/' . $slug . '/' ) ) ] = true; }
	}
	$ids = array();
	foreach ( cyberdat_closed_sections() as $term ) {
		$ids[] = $term->term_id;
		$url   = get_term_link( $term );
		if ( is_string( $url ) ) { $closed[ cyberdat_link_key( $url ) ] = true; }
	}
	$home = wp_parse_url( home_url(), PHP_URL_HOST );
	return array_filter( $items, static function ( $item ) use ( $closed, $ids, $home ) {
		if ( 'editorial_format' === ( $item->object ?? '' ) && in_array( (int) $item->object_id, $ids, true ) ) { return false; }
		$host = wp_parse_url( (string) $item->url, PHP_URL_HOST );
		return ! ( ( ! $host || $host === $home ) && isset( $closed[ cyberdat_link_key( $item->url ) ] ) );
	} );
} );

function cyberdat_is_closed_section() {
	return is_tax( 'editorial_format' ) && get_queried_object() instanceof WP_Term && ! cyberdat_section_open( get_queried_object()->slug );
}
add_filter( 'wp_robots', static function ( $robots ) {
	if ( cyberdat_is_closed_section() ) { unset( $robots['index'] ); $robots['noindex'] = true; }
	return $robots;
}, 99 );
add_filter( 'rank_math/frontend/robots', static function ( $robots ) {
	if ( cyberdat_is_closed_section() ) { $robots['index'] = 'noindex'; }
	return $robots;
}, 99 );
add_filter( 'rank_math/sitemap/entry', static function ( $url, $type, $object ) {
	return 'term' === $type && 'editorial_format' === ( $object->taxonomy ?? '' ) && ! cyberdat_section_open( $object->slug ?? '' ) ? false : $url;
}, 10, 3 );
add_filter( 'wp_sitemaps_taxonomies_query_args', static function ( $args, $taxonomy ) {
	if ( 'editorial_format' === $taxonomy ) { $args['exclude'] = array_merge( (array) ( $args['exclude'] ?? array() ), wp_list_pluck( cyberdat_closed_sections(), 'term_id' ) ); }
	return $args;
}, 10, 2 );
