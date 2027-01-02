<?php
/**
 * Guides: /guides/ with a card for each published guide, /guides/SLUG/ with the guide itself. A guide is an ordinary post of the format
 * "guides"; its text, headline and excerpt stand in the database, where an editor changes them. What does not belong into a text is in
 * guides.json: order, short name, card, pictures with their captions, titles and descriptions for search engines, "Read next".
 * The post says with the field _cyberdat_guide which entry is its own. A guide without an entry works too, only without moving pictures.
 */
defined( 'ABSPATH' ) || exit;

const CYBERDAT_GUIDE_KEY = '_cyberdat_guide';

/* ---- The data ---- */

/** The file: hub (the section) and guides, slug => entry, in order. */
function cyberdat_guide_book() {
	static $book = null;
	if ( null === $book ) {
		$data   = json_decode( (string) file_get_contents( __DIR__ . '/guides.json' ), true );
		$guides = array_column( $data['guides'] ?? array(), null, 'slug' );
		uasort( $guides, static fn( $a, $b ) => $a['order'] <=> $b['order'] );
		$book = array( 'hub' => $data['hub'] ?? array(), 'guides' => $guides );
	}
	return $book;
}

/** A post of the format guides. What is news as well stays in News and keeps its address. */
function cyberdat_is_guide( $post ) {
	$post = get_post( $post );
	if ( ! $post || 'post' !== $post->post_type ) { return false; }
	$terms = get_the_terms( $post, 'editorial_format' );
	$slugs = is_array( $terms ) ? wp_list_pluck( $terms, 'slug' ) : array();
	return in_array( 'guides', $slugs, true ) && ! in_array( 'news', $slugs, true );
}

/** The entry of a guide in guides.json, array() without one. */
function cyberdat_guide_entry( $post ) {
	$post = get_post( $post );
	return $post ? cyberdat_guide_book()['guides'][ (string) get_post_meta( $post->ID, CYBERDAT_GUIDE_KEY, true ) ] ?? array() : array();
}

/** The published guides as posts: those of guides.json in its order, then the others, newest first. Samples and protected posts are none. */
function cyberdat_guides() {
	static $known = array();
	$key = wp_cache_get_last_changed( 'posts' ) . '|' . wp_cache_get_last_changed( 'terms' );
	if ( isset( $known[ $key ] ) ) { return $known[ $key ]; }
	$posts = ! taxonomy_exists( 'editorial_format' ) ? array() : get_posts( array(
		'post_type' => 'post', 'post_status' => 'publish', 'has_password' => false, 'posts_per_page' => 200, 'orderby' => array( 'date' => 'DESC', 'ID' => 'DESC' ), 'suppress_filters' => true,
		'tax_query' => array( array( 'taxonomy' => 'editorial_format', 'field' => 'slug', 'terms' => array( 'guides' ) ) ),
	) );
	$posts = array_values( array_filter( $posts, static fn( $post ) => cyberdat_is_guide( $post ) && ! get_post_meta( $post->ID, '_cyberdat_staging_fixture', true ) && ! str_contains( $post->post_title . ' ' . $post->post_excerpt . ' ' . $post->post_content, 'SAMPLE DATA' ) ) );
	$order = static fn( $post ) => cyberdat_guide_entry( $post )['order'] ?? PHP_INT_MAX;
	usort( $posts, static fn( $a, $b ) => $order( $a ) <=> $order( $b ) ); // Equal ones keep their place.
	return ( $known = array( $key => $posts ) )[ $key ];
}

/** The published guide with this entry, null while it is not out. */
function cyberdat_guide_post( $slug ) {
	foreach ( cyberdat_guides() as $post ) {
		if ( $slug === (string) get_post_meta( $post->ID, CYBERDAT_GUIDE_KEY, true ) ) { return $post; }
	}
	return null;
}

function cyberdat_guide_title( $post ) { return html_entity_decode( wp_strip_all_tags( get_the_title( $post ) ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ); }

/** The names on the trail of the picture at the top of the section. */
function cyberdat_guide_names() {
	return array_map( static fn( $post ) => cyberdat_guide_entry( $post )['short'] ?? cyberdat_signal_cut( cyberdat_guide_title( $post ), 28 ), cyberdat_guides() );
}

/** The sections of a text, id => headline: what stands beside it as "In this guide". An editor's change of a headline shows there too. */
function cyberdat_guide_contents( $html ) {
	$found = array();
	foreach ( preg_match_all( '~<section id="([\w-]+)">(.*?)</section>~s', $html, $all, PREG_SET_ORDER ) ? $all : array() as list( , $id, $text ) ) {
		if ( preg_match( '~<h2\b[^>]*>(.*?)</h2>~s', $text, $m ) ) { $found[ $id ] = trim( html_entity_decode( wp_strip_all_tags( $m[1] ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ); }
	}
	return $found;
}

/** "7 steps", counted in the text; '' for a guide without numbered steps. */
function cyberdat_guide_steps( $post ) {
	$count = preg_match_all( '~<h2\b[^>]*>\s*Step \d+~', get_post( $post )->post_content );
	/* translators: %s: number of steps. */
	return $count ? sprintf( _n( '%s step', '%s steps', $count, 'cyberdat' ), number_format_i18n( $count ) ) : '';
}

/* ---- Pictures ---- */

function cyberdat_guide_file( $path ) { return add_query_arg( 'ver', cyberdat_theme_asset_version( $path ), get_theme_file_uri( $path ) ); }
function cyberdat_guide_still( $name, $phone = false ) { return cyberdat_guide_file( '/assets/guides/stills/' . $name . ( $phone ? '-phone' : '' ) . '.webp' ); }

/** A picture of guides.json by its name, with the file that moves it; null for a name that is not there. */
function cyberdat_guide_picture_data( $name ) {
	foreach ( cyberdat_guide_book()['guides'] as $guide ) {
		foreach ( $guide['pictures'] as $picture ) {
			if ( $picture['name'] === $name ) { return $picture + array( 'scene_file' => $guide['scene_file'] ); }
		}
	}
	return null;
}

/** Where the engine finds the moving picture: what all guides share, the file of this one, the second it stands still at. */
function cyberdat_guide_scene_attributes( $kind, $picture ) {
	return sprintf( 'data-scene-%s="%s" data-parts="%s" data-src="%s" data-still="%s"', $kind, esc_attr( $picture['name'] ), esc_url( cyberdat_guide_file( '/assets/js/guide-scenes/guide-parts.js' ) ), esc_url( cyberdat_guide_file( '/assets/js/guide-scenes/' . $picture['scene_file'] ) ), esc_attr( $picture['still'] ?? 8 ) );
}

/** A picture of a guide as HTML: the still one is an image of the page; the engine lays the moving one over it when the reader is near. */
function cyberdat_guide_figure( $name, $first = false ) {
	$picture = is_string( $name ) ? cyberdat_guide_picture_data( $name ) : null;
	if ( ! $picture ) { return ''; }
	$image = sprintf( '<picture><source media="(max-width:620px)" srcset="%s" width="720" height="1280"><img src="%s" width="1200" height="675" alt="%s" %s decoding="async"></picture>', esc_url( cyberdat_guide_still( $name, true ) ), esc_url( cyberdat_guide_still( $name ) ), esc_attr( $picture['alt'] ), $first ? 'loading="eager" fetchpriority="high"' : 'loading="lazy"' );
	if ( is_feed() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) { return '<figure>' . $image . '<figcaption>' . esc_html( $picture['caption'] ) . '</figcaption></figure>'; } // No engine there.
	$pause = sprintf( '<button class="pause" type="button" data-fig-pause data-label-pause="%1$s" data-label-play="%2$s" data-name-pause="%3$s" data-name-play="%4$s" hidden>%1$s</button>', esc_attr__( 'Pause', 'cyberdat' ), esc_attr__( 'Play', 'cyberdat' ), esc_attr__( 'Pause the pictures', 'cyberdat' ), esc_attr__( 'Play the pictures', 'cyberdat' ) );
	return '<figure' . ( $first ? ' class="hero"' : '' ) . '><div class="pic" ' . cyberdat_guide_scene_attributes( 'fig', $picture ) . '>' . $image . '</div><figcaption><span>' . esc_html( $picture['caption'] ) . '</span>' . $pause . '</figcaption></figure>';
}
/** [guide_picture name="codes"] in a text. An unknown name gives nothing. */
add_shortcode( 'guide_picture', static fn( $attributes ) => cyberdat_guide_figure( $attributes['name'] ?? '' ) );

/* ---- The text ---- */

/**
 * The text of a guide is finished HTML with commands in it. WordPress would bend its quotes, make pictures of its signs and put
 * paragraphs around it, so these three are left out for this one text and come back after it.
 */
add_filter( 'the_content', static function ( $html ) {
	if ( ! cyberdat_is_guide( get_post() ) ) { return $html; }
	$off = array();
	foreach ( array( 'wptexturize', 'convert_smilies', 'wpautop', 'shortcode_unautop', 'capital_P_dangit' ) as $name ) {
		$at = has_filter( 'the_content', $name );
		if ( false !== $at ) { remove_filter( 'the_content', $name, $at ); $off[ $name ] = $at; }
	}
	$back = static function ( $html ) use ( &$back, $off ) {
		foreach ( $off as $name => $at ) { add_filter( 'the_content', $name, $at ); }
		remove_filter( 'the_content', $back, PHP_INT_MAX );
		// A guide that is not out yet has no page: its name stays, the link goes.
		return preg_replace_callback( '~<a href="/guides/([a-z0-9-]+)/">(.*?)</a>~s', static fn( $m ) => cyberdat_guide_post( $m[1] ) || ! isset( cyberdat_guide_book()['guides'][ $m[1] ] ) ? $m[0] : $m[2], $html ) ?? $html;
	};
	add_filter( 'the_content', $back, PHP_INT_MAX );
	return $html;
}, 1 );

/** "Read next": tools whose page is open and guides that are out, [kind, name, address]. */
function cyberdat_guide_next( $post ) {
	$entry = cyberdat_guide_entry( $post );
	$next  = array();
	$tools = $entry ? array_column( cyberdat_available_tools(), null, 'slug' ) : array();
	$names = array( 'lotl-command-analyzer' => 'LotL Command Analyzer' ); // The catalogue has a longer one.
	foreach ( $entry['tools'] ?? array() as $slug ) {
		if ( isset( $tools[ $slug ] ) ) { $next[] = array( __( 'Tool', 'cyberdat' ), $names[ $slug ] ?? $tools[ $slug ]['title'], $tools[ $slug ]['ready_url'] ); }
	}
	foreach ( $entry['guides'] ?? array() as $slug ) {
		$guide = cyberdat_guide_post( $slug );
		if ( $guide ) { $next[] = array( __( 'Guide', 'cyberdat' ), cyberdat_guide_title( $guide ), get_permalink( $guide ) ); }
	}
	return $next;
}

/** On the page of a tool: the published guides that use it. */
function cyberdat_tool_guides() {
	$slug   = (string) get_post_field( 'post_name', get_the_ID() );
	$guides = array_filter( cyberdat_guides(), static fn( $post ) => in_array( $slug, cyberdat_guide_entry( $post )['tools'] ?? array(), true ) );
	if ( ! $guides ) { return; }
	echo '<nav class="cyberdat-tool-related" aria-labelledby="tool-guides"><h2 id="tool-guides">' . esc_html__( 'Step by step: guides with this tool', 'cyberdat' ) . '</h2><ul>';
	foreach ( $guides as $guide ) { echo '<li><a href="' . esc_url( get_permalink( $guide ) ) . '">' . esc_html( cyberdat_guide_title( $guide ) ) . '</a></li>'; }
	echo '</ul></nav>';
}

/* ---- Addresses ---- */

/** Added while WordPress reads its stored rules, as those of News: no flush, nothing in the database. */
add_filter( 'option_rewrite_rules', static function ( $rules ) {
	if ( ! is_array( $rules ) || ! $rules ) { return $rules; }
	return array(
		'^guides/?$'                          => 'index.php?editorial_format=guides',
		'^guides/feed/?$'                     => 'index.php?editorial_format=guides&feed=rss2',
		'^guides/page/([0-9]{1,5})/?$'        => 'index.php?editorial_format=guides&paged=$matches[1]',
		'^guides/([^/]+)/(?:feed/)?embed/?$'  => 'index.php?name=$matches[1]&cyberdat_guide=1&embed=true',
		'^guides/([^/]+)/feed/?$'             => 'index.php?name=$matches[1]&cyberdat_guide=1&feed=rss2',
		'^guides/([^/]+)/?$'                  => 'index.php?name=$matches[1]&cyberdat_guide=1',
	) + $rules;
} );
add_filter( 'query_vars', static function ( $vars ) { $vars[] = 'cyberdat_guide'; return $vars; } );

/** Only guides move below /guides/; every other post keeps the address it has. */
add_filter( 'post_link', static function ( $url, $post, $leave = false ) {
	$plain = ! get_option( 'permalink_structure' ) || str_contains( $url, '?p=' ); // A draft has no address of its own yet.
	return $plain || ! cyberdat_is_guide( $post ) ? $url : home_url( user_trailingslashit( 'guides/' . ( $leave ? '%postname%' : $post->post_name ) ) );
}, 10, 3 );

/** One address for each post: /SLUG/ of a guide leads to /guides/SLUG/, /guides/SLUG/ of any other post to its own. The section has one page. */
add_action( 'template_redirect', static function () {
	global $wp_query;
	if ( is_tax( 'editorial_format', 'guides' ) && ! is_feed() && is_paged() ) {
		$wp_query->set_404();
		status_header( 404 );
		nocache_headers();
		return;
	}
	if ( ! is_singular( 'post' ) || is_preview() || is_embed() || is_feed() || ! get_option( 'permalink_structure' ) ) { return; }
	$id = get_queried_object_id();
	if ( (bool) get_query_var( 'cyberdat_guide' ) === cyberdat_is_guide( $id ) || 'publish' !== get_post_status( $id ) ) { return; }
	if ( wp_safe_redirect( get_permalink( $id ), 301 ) ) { exit; }
}, 1 );

/** All guides on one page, in the order of guides.json. */
add_action( 'pre_get_posts', static function ( $query ) {
	if ( is_admin() || ! $query->is_main_query() || ! $query->is_tax( 'editorial_format', 'guides' ) || (int) $query->get( 'paged' ) > 1 ) { return; }
	$query->set( 'post__in', wp_list_pluck( cyberdat_guides(), 'ID' ) ?: array( 0 ) );
	if ( $query->is_feed() ) { return; } // The newest first, as in every feed.
	$query->set( 'orderby', 'post__in' );
	$query->set( 'ignore_sticky_posts', true );
	$query->set( 'nopaging', true );
} );

/* ---- Pages and their files ---- */

function cyberdat_is_guide_page() { return is_singular( 'post' ) && cyberdat_is_guide( get_queried_object_id() ); }
function cyberdat_is_guides_hub() { return is_tax( 'editorial_format', 'guides' ) && ! is_paged() && ! is_404(); }

add_filter( 'template_include', static function ( $template ) {
	$file = cyberdat_is_guide_page() && ! is_embed() && ! is_feed() ? get_theme_file_path( '/single-guide.php' ) : '';
	return $file && is_file( $file ) ? $file : $template;
} );
add_action( 'wp_enqueue_scripts', static function () {
	$guide = cyberdat_is_guide_page();
	if ( ! $guide && ! cyberdat_is_guides_hub() ) { return; }
	if ( $guide ) { wp_dequeue_style( 'cyberdat-article-v3' ); }
	cyberdat_design_style( 'cyberdat-guides', '/assets/css/guides.css', array( 'cyberdat-design' ) );
	if ( ! $guide ) { return; } // The section has the engine of its head.
	cyberdat_design_style( 'cyberdat-section-hero', '/assets/css/section-hero.css', array( 'cyberdat-design' ) ); // The fonts.
	cyberdat_design_script( 'cyberdat-scene-engine', cyberdat_scene_path( 'engine' ) );
	cyberdat_design_script( 'cyberdat-guides', '/assets/js/guides.js' );
}, 33 );
add_filter( 'body_class', static function ( $classes ) { if ( cyberdat_is_guide_page() ) { $classes[] = 'cd-guide'; } return $classes; } );

/* ---- Search engines and preview cards. Rank Math prints the tags; here are only the words, and nothing is stored. ---- */

/** What guides.json says about this page: title, description, og_image; array() elsewhere. */
function cyberdat_guide_seo() {
	if ( cyberdat_is_guides_hub() ) { return cyberdat_guide_book()['hub']; }
	return cyberdat_is_guide_page() ? cyberdat_guide_entry( get_queried_object_id() ) : array();
}
/** An editor who writes an own title or description into the fields of Rank Math gets it. */
function cyberdat_guide_words( $field, $theirs ) {
	$seo = cyberdat_guide_seo();
	return empty( $seo[ $field ] ) || ( is_singular() && '' !== trim( (string) get_post_meta( get_queried_object_id(), 'rank_math_' . $field, true ) ) ) ? $theirs : $seo[ $field ];
}
foreach ( array( 'title', 'description' ) as $cyberdat_field ) {
	foreach ( array( 'frontend/' . $cyberdat_field, 'opengraph/facebook/og_' . $cyberdat_field, 'opengraph/twitter/twitter_' . $cyberdat_field ) as $cyberdat_tag ) {
		add_filter( 'rank_math/' . $cyberdat_tag, static fn( $text ) => cyberdat_guide_words( $cyberdat_field, $text ), 99 );
	}
}
unset( $cyberdat_field, $cyberdat_tag );
add_filter( 'pre_get_document_title', static fn( $title ) => defined( 'RANK_MATH_VERSION' ) ? $title : cyberdat_guide_words( 'title', $title ), 20 );

/** The card picture, once: 1200 x 630. */
function cyberdat_guide_card() {
	$seo = cyberdat_guide_seo();
	return empty( $seo['og_image'] ) ? null : array( 'url' => get_theme_file_uri( '/assets/guides/' . $seo['og_image'] ), 'width' => 1200, 'height' => 630, 'type' => 'image/jpeg', 'alt' => $seo['h1'] );
}
foreach ( array( 'facebook', 'twitter' ) as $cyberdat_network ) {
	add_filter( 'rank_math/opengraph/' . $cyberdat_network . '/image', static fn( $url ) => cyberdat_guide_card()['url'] ?? $url, 99 );
	add_filter( 'rank_math/opengraph/' . $cyberdat_network . '/image_array', static fn( $image ) => cyberdat_guide_card() ?? $image, 99 );
}
unset( $cyberdat_network );
add_filter( 'rank_math/opengraph/facebook/article_section', static fn( $name ) => cyberdat_is_guide_page() ? __( 'Guides', 'cyberdat' ) : $name );
add_filter( 'rank_math/frontend/canonical', static fn( $url ) => cyberdat_is_guides_hub() ? home_url( '/guides/' ) : $url, 99 ); // Whatever address the format has elsewhere.
add_filter( 'rank_math/opengraph/type', static fn( $type ) => cyberdat_is_guides_hub() ? 'website' : $type );

/** The path to this page, for search engines: Home, Guides and, on a guide, its headline. */
function cyberdat_guide_breadcrumbs( $url, $title = '' ) {
	$steps = array( array( __( 'Home', 'cyberdat' ), home_url( '/' ) ), array( __( 'Guides', 'cyberdat' ), home_url( '/guides/' ) ) );
	if ( '' !== $title ) { $steps[] = array( $title, $url ); }
	return array( '@type' => 'BreadcrumbList', '@id' => $url . '#breadcrumb', 'itemListElement' => array_map( static fn( $i, $step ) => array( '@type' => 'ListItem', 'position' => $i + 1, 'item' => array( '@id' => $step[1], 'name' => $step[0] ) ), array_keys( $steps ), $steps ) );
}

/** A guide is a TechArticle of the editorial office, the section a CollectionPage with the list of its guides. After inc/visitors.php, which takes the persons out. */
function cyberdat_guide_schema( $data ) {
	$guide = cyberdat_is_guide_page();
	if ( ! is_array( $data ) || ( ! $guide && ! cyberdat_is_guides_hub() ) ) { return $data; }
	$url   = $guide ? get_permalink( get_queried_object_id() ) : home_url( '/guides/' );
	$title = $guide ? cyberdat_guide_title( get_queried_object_id() ) : cyberdat_guide_book()['hub']['h1'];
	$about = cyberdat_guide_words( 'description', $guide ? wp_strip_all_tags( get_the_excerpt( get_queried_object_id() ) ) : '' );
	$card  = cyberdat_guide_card();
	$data  = array_filter( $data, static fn( $node ) => ! array_intersect( array( 'Article', 'BlogPosting', 'NewsArticle', 'TechArticle', 'BreadcrumbList' ), (array) ( $node['@type'] ?? array() ) ) );
	$data['BreadcrumbList'] = cyberdat_guide_breadcrumbs( $url, $guide ? $title : '' );
	$data['WebPage']        = array( '@type' => $guide ? 'WebPage' : 'CollectionPage', '@id' => $url . '#webpage', 'url' => $url, 'breadcrumb' => array( '@id' => $url . '#breadcrumb' ) ) + array_filter( array( 'description' => $about ) ) + ( $data['WebPage'] ?? array() ) + array( 'name' => $title );
	if ( $guide ) {
		$post  = get_post( get_queried_object_id() );
		$entry = cyberdat_guide_entry( $post );
		$data['richSnippet'] = array_filter( array(
			'@type' => 'TechArticle', '@id' => $url . '#article', 'headline' => $title, 'description' => $about, 'url' => $url, 'articleSection' => __( 'Guides', 'cyberdat' ),
			'image' => $card ? array( '@type' => 'ImageObject', 'url' => $card['url'], 'width' => 1200, 'height' => 630 ) : null,
			'datePublished' => get_post_time( DATE_W3C, false, $post ), 'dateModified' => get_post_modified_time( DATE_W3C, false, $post ),
			'dependencies' => implode( ', ', $entry['needs'] ?? array() ), 'inLanguage' => get_bloginfo( 'language' ),
			'author' => array( '@type' => 'Organization', 'name' => CYBERDAT_BYLINE, 'url' => home_url( '/' ) ),
			'publisher' => isset( $data['publisher']['@id'] ) ? array( '@id' => $data['publisher']['@id'] ) : array( '@type' => 'Organization', 'name' => 'CyberDat', 'url' => home_url( '/' ) ),
			'mainEntityOfPage' => array( '@id' => $url . '#webpage' ),
		) );
		return $data;
	}
	$guides = cyberdat_guides();
	$data['WebPage']['mainEntity'] = array( '@type' => 'ItemList', 'numberOfItems' => count( $guides ), 'itemListElement' => array_map( static fn( $i, $post ) => array( '@type' => 'ListItem', 'position' => $i + 1, 'url' => get_permalink( $post ), 'name' => cyberdat_guide_title( $post ) ), array_keys( $guides ), $guides ) );
	return $data;
}
add_filter( 'rank_math/json_ld', 'cyberdat_guide_schema', 1000 );

/** Rank Math leaves the canonical out where a page is noindex, as everything on staging is. It is shown there so that it can be checked (as on the tools). */
add_action( 'rank_math/head', static function () {
	$head = 'staging' === wp_get_environment_type() && cyberdat_guide_seo() && function_exists( 'rank_math' ) ? rank_math()->head ?? null : null;
	if ( $head instanceof \RankMath\Frontend\Head && false === has_action( 'rank_math/head', array( $head, 'canonical' ) ) ) { $head->canonical(); }
}, 19 );
add_action( 'wp_head', static function () { // WordPress itself gives one to a guide, never to a section.
	if ( cyberdat_is_guides_hub() && ! defined( 'RANK_MATH_VERSION' ) ) { echo '<link rel="canonical" href="' . esc_url( home_url( '/guides/' ) ) . '">' . "\n"; }
} );

/** The section stands in the sitemap of the formats; where that one is switched off, in the sitemap of the pages. */
add_filter( 'rank_math/sitemap/page_content', static function ( $xml ) {
	if ( ! cyberdat_section_open( 'guides' ) || ! class_exists( '\RankMath\Helper' ) || \RankMath\Helper::get_settings( 'sitemap.tax_editorial_format_sitemap' ) ) { return $xml; }
	return $xml . "\t<url>\n\t\t<loc>" . esc_url( home_url( '/guides/' ) ) . "</loc>\n\t</url>\n";
} );
