<?php
/** Links that depend on the site: the legal pages of the footer and the current section of the menu. */
defined( 'ABSPATH' ) || exit;

/** Footer pages that exist and are published, [label, url]. A missing page gives no link and no placeholder. */
function cyberdat_footer_pages() {
	$pages = array(
		array( __( 'Impressum', 'cyberdat' ), array( 'impressum' ) ),
		array( __( 'Privacy', 'cyberdat' ), array( 'privacy', 'privacy-policy', 'datenschutz' ) ),
		array( __( 'Editorial policy', 'cyberdat' ), array( 'editorial-policy' ) ),
		array( __( 'AI disclosure', 'cyberdat' ), array( 'ai-disclosure' ) ),
	);
	$links = array();
	foreach ( $pages as list( $label, $slugs ) ) {
		$found = array_filter( array_map( 'get_page_by_path', $slugs ) );
		if ( in_array( 'privacy-policy', $slugs, true ) && get_option( 'wp_page_for_privacy_policy' ) ) {
			array_unshift( $found, get_post( (int) get_option( 'wp_page_for_privacy_policy' ) ) );
		}
		foreach ( $found as $page ) {
			if ( $page && 'publish' === $page->post_status ) {
				$links[] = array( $label, get_permalink( $page ) );
				break;
			}
		}
	}
	return $links;
}

/** [path => aria-current value]: "page" for the page itself, "true" for the section it belongs to. */
function cyberdat_current_paths() {
	$paths = array();
	$add   = static function ( $url, $value ) use ( &$paths ) {
		if ( is_string( $url ) && '' !== $url ) { $paths[ untrailingslashit( (string) wp_parse_url( $url, PHP_URL_PATH ) ) ] = $value; }
	};
	if ( is_front_page() ) {
		$add( home_url( '/' ), 'page' );
	} elseif ( is_page() ) {
		foreach ( get_post_ancestors( get_queried_object_id() ) as $parent ) { $add( get_permalink( $parent ), 'true' ); }
		$add( get_permalink( get_queried_object_id() ), 'page' );
	} elseif ( is_singular( 'post' ) ) {
		$formats = get_the_terms( get_queried_object_id(), 'editorial_format' );
		foreach ( is_array( $formats ) ? $formats : array() as $term ) { $add( get_term_link( $term ), 'true' ); }
	} elseif ( function_exists( 'cyberdat_is_ai_news' ) && cyberdat_is_ai_news() ) {
		$add( get_post_type_archive_link( 'ai_news' ), is_post_type_archive( 'ai_news' ) && ! is_paged() ? 'page' : 'true' );
	} elseif ( is_category() || is_tax() ) {
		if ( is_category() ) { $add( home_url( '/topics/' ), 'true' ); }
		$add( get_term_link( get_queried_object() ), is_paged() ? 'true' : 'page' );
	}
	return $paths;
}

/** Marks the current section in finished menu HTML, whatever produced it (WordPress menu, fallback, added items). */
function cyberdat_mark_current( $html ) {
	$paths = cyberdat_current_paths();
	$tags  = new WP_HTML_Tag_Processor( $html );
	$host  = wp_parse_url( home_url(), PHP_URL_HOST );
	while ( $tags->next_tag( 'a' ) ) {
		$url  = wp_parse_url( (string) $tags->get_attribute( 'href' ) );
		$path = untrailingslashit( $url['path'] ?? '' );
		if ( is_array( $url ) && ( $url['host'] ?? $host ) === $host && isset( $paths[ $path ] ) && ! isset( $url['fragment'] ) ) {
			$tags->set_attribute( 'aria-current', $paths[ $path ] );
		} elseif ( null !== $tags->get_attribute( 'aria-current' ) ) {
			$tags->remove_attribute( 'aria-current' );
		}
	}
	return $tags->get_updated_html();
}
