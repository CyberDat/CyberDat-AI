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

/**
 * What a link points to, so that two spellings of one address are equal: "id:12" for ?page_id=12 or ?p=12, else the path with
 * the query that chooses a list (?cat=3). The front page is "" however it is linked, and nothing else is.
 */
function cyberdat_link_key( $url ) {
	$parts = wp_parse_url( html_entity_decode( (string) $url, ENT_QUOTES, 'UTF-8' ) );
	wp_parse_str( $parts['query'] ?? '', $query );
	$id = absint( $query['page_id'] ?? $query['p'] ?? 0 );
	if ( $id ) { return 'page' === get_option( 'show_on_front' ) && (int) get_option( 'page_on_front' ) === $id ? '' : 'id:' . $id; }
	$path = untrailingslashit( $parts['path'] ?? '' );
	$home = untrailingslashit( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ) );
	$list = array_filter( array_diff_key( $query, array_flip( array( 'paged', 'page', 'utm_source', 'utm_medium', 'utm_campaign' ) ) ), 'is_string' );
	ksort( $list );
	return ( $path === $home ? '' : $path ) . ( $list ? '?' . http_build_query( $list ) : '' );
}

/** [cyberdat_link_key() => aria-current value]: "page" for the page itself, "true" for the section it belongs to. */
function cyberdat_current_paths() {
	$paths = array();
	$add   = static function ( $url, $value, $id = 0 ) use ( &$paths ) {
		if ( is_string( $url ) && '' !== $url ) { $paths[ cyberdat_link_key( $url ) ] = $value; }
		if ( $id ) { $paths[ 'id:' . $id ] = $value; }
	};
	if ( is_front_page() ) {
		$add( home_url( '/' ), 'page' );
	} elseif ( is_page() ) {
		foreach ( get_post_ancestors( get_queried_object_id() ) as $parent ) { $add( get_permalink( $parent ), 'true', $parent ); }
		$add( get_permalink( get_queried_object_id() ), 'page', get_queried_object_id() );
	} elseif ( is_singular( 'post' ) ) {
		$formats = get_the_terms( get_queried_object_id(), 'editorial_format' );
		foreach ( is_array( $formats ) ? $formats : array() as $term ) { $add( get_term_link( $term ), 'true' ); }
		if ( cyberdat_news_topic_of( get_queried_object_id() ) ) { $add( home_url( '/news/' ), 'true' ); } // An article of the worker has no format.
	} elseif ( function_exists( 'cyberdat_is_ai_news' ) && cyberdat_is_ai_news() ) {
		$add( home_url( '/news/' ), 'true' ); // AI is a topic of News.
	} elseif ( cyberdat_news_request() ) {
		$add( home_url( '/news/' ), is_paged() || cyberdat_news_is_topic() ? 'true' : 'page' );
	} elseif ( is_category() || is_tax() ) {
		if ( is_category() ) { $add( home_url( '/topics/' ), 'true' ); }
		$add( get_term_link( get_queried_object() ), is_paged() ? 'true' : 'page' );
	}
	if ( ! is_front_page() ) { unset( $paths[''] ); } // the front page is current only on the front page
	return $paths;
}

/** Marks the current section in finished menu HTML, whatever produced it (WordPress menu, fallback, added items). */
function cyberdat_mark_current( $html ) {
	$paths = cyberdat_current_paths();
	$tags  = new WP_HTML_Tag_Processor( $html );
	$host  = wp_parse_url( home_url(), PHP_URL_HOST );
	while ( $tags->next_tag( 'a' ) ) {
		$href = (string) $tags->get_attribute( 'href' );
		$url  = wp_parse_url( $href );
		$key  = cyberdat_link_key( $href );
		if ( is_array( $url ) && ( $url['host'] ?? $host ) === $host && isset( $paths[ $key ] ) && ! isset( $url['fragment'] ) ) {
			$tags->set_attribute( 'aria-current', $paths[ $key ] );
		} elseif ( null !== $tags->get_attribute( 'aria-current' ) ) {
			$tags->remove_attribute( 'aria-current' );
		}
	}
	return $tags->get_updated_html();
}
