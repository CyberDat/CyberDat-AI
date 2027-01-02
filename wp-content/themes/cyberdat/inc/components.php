<?php
/**
 * Reusable presentation components: badge, cover, card, list, bento, feed, section head, empty state.
 * A new section (AI News is next) passes posts to these functions; it needs no markup or CSS of its own.
 * One accent for every category. Coral means one thing only: CISA lists the subject as exploited.
 */
defined( 'ABSPATH' ) || exit;

function cyberdat_component( $name, $args = array() ) {
	get_template_part( 'template-parts/components/' . $name, null, $args );
}

function cyberdat_badge( $label, $tone = '' ) {
	if ( '' === (string) $label ) { return; }
	printf( '<span class="cd-badge%s">%s</span>', in_array( $tone, array( 'alert', 'ai' ), true ) ? ' cd-badge--' . $tone : '', esc_html( $label ) );
}

/** What a card says about a story, array( badge, badge tone, second label ). A story of News has the label of its tab there, any other its format. */
function cyberdat_story_labels( $story ) {
	$topic = cyberdat_news_topics()[ cyberdat_news_topic_of( $story->ID ) ] ?? null;
	if ( 'ai_news' === $story->post_type && function_exists( 'cdan_item' ) ) {
		$item = cdan_item( $story );
		return array( $topic['label'] ?? __( 'AI', 'cyberdat' ), 'ai', $item['topic']->name ?? $item['label'] );
	}
	if ( $topic ) { return array( $topic['label'], 'ai' === $topic['tone'] ? 'ai' : '', cyberdat_editorial_category( $story->ID ) ); }
	return array( cyberdat_editorial_format( $story->ID ), '', cyberdat_editorial_category( $story->ID ) );
}

/**
 * A headline as HTML, the name of its product marked. $product is the stored fact of the story ("SharePoint Server",
 * "Secure Firewall Management Center (FMC)"); the headline may use it in full, without the brackets, only what stands in them,
 * or its beginning. One word alone counts only when nothing but a general word was left out. Nothing is guessed: without a match
 * the headline stays plain.
 */
function cyberdat_headline( $title, $product = '' ) {
	$name  = trim( preg_replace( '/\s*\([^()]*\)/u', '', $product ) );
	$names = array( trim( $product ), $name );
	$words = preg_split( '/\s+/u', $name, -1, PREG_SPLIT_NO_EMPTY );
	$plain = true; // Only general words were left out so far.
	while ( count( $words ) > 1 ) {
		$left  = array_pop( $words );
		$plain = $plain && preg_match( '/^(?:\p{Ll}.*|(?i:server|software|appliances?|firmware|platform|services?|models?|family|series|api))$/u', $left );
		if ( $plain || count( $words ) > 1 ) { $names[] = implode( ' ', $words ); }
	}
	if ( preg_match_all( '/\(([^()\s]{3,})\)/u', $product, $short ) ) { $names = array_merge( $names, $short[1] ); }
	foreach ( $names as $try ) {
		if ( mb_strlen( $try ) < 2 || ! preg_match( '/\p{L}/u', $try ) ) { continue; }
		// Several words are found in any case, one word only as it is written: "Dawn" is not "dawn".
		$pattern = '/(?<![\p{L}\p{N}])' . preg_replace( '/\s+/u', '\s+', preg_quote( $try, '/' ) ) . '(?![\p{L}\p{N}])/u' . ( preg_match( '/\s/u', $try ) ? 'i' : '' );
		if ( preg_match( $pattern, $title, $m, PREG_OFFSET_CAPTURE ) ) {
			return esc_html( substr( $title, 0, $m[0][1] ) ) . '<span class="cd-product">' . esc_html( $m[0][0] ) . '</span>' . esc_html( substr( $title, $m[0][1] + strlen( $m[0][0] ) ) );
		}
	}
	return esc_html( $title );
}

/** The product a stored C2 article names among its key facts, or ''. */
function cyberdat_story_product( $html ) {
	return preg_match( '~<dt>Product</dt><dd\b[^>]*>(.*?)</dd>~s', (string) $html, $m ) ? trim( html_entity_decode( wp_strip_all_tags( $m[1] ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ) : '';
}

/** The finished HTML of a C2 article with the product marked in its headline. The content plugin draws the article and stays as it is. */
function cyberdat_mark_headline( $html ) {
	$product = cyberdat_story_product( $html );
	if ( '' === $product ) { return $html; }
	return preg_replace_callback( '~(<h1\b[^>]*>)([^<]+)(</h1>)~', static function ( $m ) use ( $product ) {
		return $m[1] . cyberdat_headline( html_entity_decode( $m[2], ENT_QUOTES | ENT_HTML5, 'UTF-8' ), $product ) . $m[3];
	}, $html, 1 ) ?? $html;
}

/** Minutes at 220 words, counted in the stored text. */
function cyberdat_reading_minutes( $post ) {
	$words = preg_split( '/\s+/u', trim( wp_strip_all_tags( strip_shortcodes( $post->post_content ) ) ), -1, PREG_SPLIT_NO_EMPTY );
	return max( 1, (int) ceil( count( $words ) / 220 ) );
}

/** CVE ids of the validated KEV catalogue as keys; empty when no catalogue is available. */
function cyberdat_kev_ids() {
	static $ids = null;
	if ( null === $ids ) {
		$view = cyberdat_kev_view();
		$ids  = array_fill_keys( array_column( $view['cache']['catalog']['vulnerabilities'] ?? array(), 'cveID' ), true );
	}
	return $ids;
}

/** The first CVE a story names that CISA lists as exploited, or ''. Read from data, never set by hand. */
function cyberdat_story_kev( $post ) {
	if ( ! preg_match_all( '/\bCVE-\d{4}-\d{4,19}\b/i', $post->post_title . ' ' . wp_strip_all_tags( $post->post_content ), $found ) ) { return ''; }
	foreach ( $found[0] as $id ) {
		if ( isset( cyberdat_kev_ids()[ strtoupper( $id ) ] ) ) { return strtoupper( $id ); }
	}
	return '';
}

/**
 * The illustration of a story without the words of its cover, for a list that writes the headline itself. '' when the content
 * plugin knows none; a story without a clean picture of its own gets its cover from the same address.
 */
function cyberdat_clean_picture( $post, $attributes ) {
	$url = function_exists( 'cdca_publication_clean_image' ) ? cdca_publication_clean_image( get_post( $post )->ID ?? 0 ) : '';
	if ( '' === $url ) { return ''; }
	$html = '<img width="1600" height="900" src="' . esc_url( $url ) . '"';
	foreach ( array_diff_key( $attributes, array( 'sizes' => 1 ) ) as $name => $value ) { $html .= ' ' . $name . '="' . esc_attr( $value ) . '"'; }
	return $html . '>';
}

/**
 * Cover image: the featured image with WordPress's own srcset, else a quiet pattern of the same size (no layout shift).
 * The proportional sizes are used: the theme's older 8:5 crops would cut a 16:9 cover on both sides.
 * $args: sizes, size, eager (only for the one image above the fold), words (the page of the article: the cover with its text), logo (that
 * of the company in the corner of a clean picture).
 */
function cyberdat_cover( $post, $args = array() ) {
	$args  = wp_parse_args( $args, array( 'sizes' => '(min-width: 64rem) 300px, (min-width: 40rem) 46vw, 92vw', 'eager' => false, 'size' => 'medium_large', 'words' => false, 'logo' => true ) );
	$id    = get_post_thumbnail_id( $post );
	$image = '';
	$logo  = '';
	if ( $id ) {
		$attributes = array(
			'alt'      => trim( wp_strip_all_tags( (string) get_post_meta( $id, '_wp_attachment_image_alt', true ) ) ),
			'loading'  => $args['eager'] ? 'eager' : 'lazy',
			'decoding' => 'async',
			'sizes'    => $args['sizes'],
		);
		if ( $args['eager'] ) { $attributes['fetchpriority'] = 'high'; }
		$image = $args['words'] ? '' : cyberdat_clean_picture( $post, $attributes );
		if ( '' !== $image && $args['logo'] ) { $logo = cyberdat_news_logo( $post ); }
		if ( '' === $image ) { $image = wp_get_attachment_image( $id, $args['size'], false, $attributes ); }
	}
	echo '<span class="cd-cover' . ( $image ? '' : ' cd-cover--empty' ) . '">' . $image . $logo . '</span>'; // Image HTML generated by WordPress, the logo is escaped in cyberdat_news_logo().
}

/** Running text of a stored story: without headings, and for a C2 article only its sections (no badge, facts or sources). */
function cyberdat_story_text( $story ) {
	$html = $story->post_content;
	if ( preg_match( '~<div class="cdca-article-main">(.*?)(?:<section class="cdca-article-(?:unknowns|sources)"|$)~s', $html, $main ) ) { $html = preg_replace( array( '~<sup\b[^>]*>.*?</sup>~s', '~<span class="cdca-article-step-label">.*?</span>~s', '~<table\b.*?</table>~s' ), '', $main[1] ); }
	$html = preg_replace( array( '~<h[1-6][^>]*>.*?</h[1-6]>~s', '~</(?:p|div|li|td|th|section)>~' ), ' ', excerpt_remove_blocks( $html ) );
	return trim( preg_replace( '/\s+/u', ' ', html_entity_decode( wp_strip_all_tags( strip_shortcodes( $html ) ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ) );
}

/** The summary an editor wrote; when it is short or only repeats the title, the article's own opening text continues it. */
function cyberdat_teaser( $story, $words ) {
	if ( 'ai_news' === $story->post_type ) { return wp_trim_words( html_entity_decode( get_the_excerpt( $story ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ), max( 40, $words ) ); } // Its dek is a complete summary.
	$body = cyberdat_story_text( $story );
	$text = has_excerpt( $story ) ? trim( html_entity_decode( wp_strip_all_tags( strip_shortcodes( get_the_excerpt( $story ) ) ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ) : '';
	if ( $text === trim( html_entity_decode( get_the_title( $story ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ) ) { $text = ''; }
	if ( '' === $text || ( $body && 0 === strpos( $body, $text ) ) ) { $text = $body ?: $text; } elseif ( $body && str_word_count( $text ) < $words ) { $text .= ( preg_match( '/[.!?…]$/u', $text ) ? ' ' : '. ' ) . $body; }
	return wp_trim_words( $text, $words );
}

function cyberdat_section_head( $title, $id, $url = '', $link = '' ) {
	printf( '<div class="cd-section-head"><h2 id="%s">%s</h2>', esc_attr( $id ), esc_html( $title ) );
	if ( $url ) { printf( '<a href="%s">%s <span aria-hidden="true">→</span></a>', esc_url( $url ), esc_html( $link ) ); }
	echo '</div>';
}

function cyberdat_empty( $title, $text = '' ) {
	printf( '<div class="cd-empty"><p class="cd-empty__title">%s</p>', esc_html( $title ) );
	if ( $text ) { printf( '<p>%s</p>', esc_html( $text ) ); }
	echo '</div>';
}

/** A section page: on its first page the newest five as in The Briefing, below and on later pages the stream. */
function cyberdat_section_stories( $stories, $first_page ) {
	$lead = $first_page ? array_slice( $stories, 0, 5 ) : array();
	cyberdat_component( 'bento', array( 'stories' => $lead, 'heading' => 2, 'eager' => true ) );
	cyberdat_component( 'feed', array( 'stories' => array_slice( $stories, count( $lead ) ), 'heading' => 2, 'eager' => ! $lead ) );
}

/**
 * Public stories, newest first, AI News among them. $args adds a taxonomy or category filter, which only posts have; drafts and protected posts
 * never appear. Without a filter the guides are left out: they are no news and have a section of their own.
 */
function cyberdat_stories( $count, $exclude = array(), $args = array() ) {
	$guides = empty( $args ) ? wp_list_pluck( cyberdat_guides(), 'ID' ) : array();
	$query = new WP_Query( array_merge( $args, array(
		'post_type' => cyberdat_ai_news_active() && empty( $args['tax_query'] ) ? array( 'post', 'ai_news' ) : 'post', 'post_status' => 'publish', 'has_password' => false, 'posts_per_page' => (int) $count,
		'orderby' => array( 'date' => 'DESC', 'ID' => 'DESC' ), 'ignore_sticky_posts' => true, 'no_found_rows' => true,
		'post__not_in' => array_values( array_map( 'intval', array_filter( array_merge( $exclude, $guides ) ) ) ),
	) ) );
	return $query->posts;
}

/** Stories of one or more editorial formats (news, analysis, guides, learning). */
function cyberdat_format_stories( $formats, $count, $exclude = array() ) {
	if ( ! taxonomy_exists( 'editorial_format' ) ) { return array(); }
	return cyberdat_stories( $count, $exclude, array( 'tax_query' => array( array( 'taxonomy' => 'editorial_format', 'field' => 'slug', 'terms' => $formats ) ) ) );
}

/** Tools whose page is published and reviewed, in catalogue order, with their real address. */
function cyberdat_available_tools() {
	$ready = array();
	foreach ( cyberdat_ready_tools() as $post ) { $ready[ $post->post_name ] = get_permalink( $post ); }
	$out = array();
	foreach ( cyberdat_planned_tools() as $tool ) {
		if ( 'available' === $tool['status'] && isset( $ready[ $tool['slug'] ] ) ) { $out[] = array_merge( $tool, array( 'ready_url' => $ready[ $tool['slug'] ] ) ); }
	}
	return $out;
}
