<?php
/** Parts of the ordinary article page (single-post.php): the full-width cover and the contents. */
defined( 'ABSPATH' ) || exit;

/** The featured image as the wide figure of the approved article; '' without one, or when the text already shows it. */
function cyberdat_article_cover( $story ) {
	$id = get_post_thumbnail_id( $story );
	if ( ! $id || preg_match( '/wp-image-' . (int) $id . '\b/', $story->post_content ) ) { return ''; }
	$image = wp_get_attachment_image( $id, 'full', false, array(
		'alt'      => trim( wp_strip_all_tags( (string) get_post_meta( $id, '_wp_attachment_image_alt', true ) ) ),
		'loading'  => 'eager', 'fetchpriority' => 'high', 'decoding' => 'async', 'sizes' => '(min-width: 1260px) 1180px, 94vw',
	) );
	if ( ! $image ) { return ''; }
	$caption = trim( wp_strip_all_tags( (string) wp_get_attachment_caption( $id ) ) );
	if ( cyberdat_is_ai_picture( $id ) ) { $caption = ''; } // Said in the grey line.
	return '<figure class="cdca-article-hero has-image">' . $image . ( $caption ? '<figcaption>' . esc_html( $caption ) . '</figcaption>' : '' ) . '</figure>';
}

/** Gives every h2 an id and lists them: array( html, array( id => text ) ). A list needs at least two headings. */
function cyberdat_article_contents( $html ) {
	preg_match_all( '/\sid=(["\'])(.*?)\1/i', $html, $used );
	$used  = array_fill_keys( $used[2], true );
	$found = array();
	$html  = preg_replace_callback( '~<h2\b([^>]*)>(.*?)</h2>~is', static function ( $m ) use ( &$used, &$found ) {
		$text = trim( preg_replace( '/\s+/u', ' ', html_entity_decode( wp_strip_all_tags( $m[2] ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ) );
		if ( '' === $text ) { return $m[0]; }
		if ( preg_match( '/\sid=(["\'])(.+?)\1/i', $m[1], $own ) ) {
			$found[ html_entity_decode( $own[2], ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ] = $text;
			return $m[0];
		}
		$base = $id = sanitize_title( $text ) ?: 'section';
		for ( $n = 2; isset( $used[ $id ] ); $n++ ) { $id = $base . '-' . $n; }
		$used[ $id ]  = true;
		$found[ $id ] = $text;
		return '<h2 id="' . esc_attr( $id ) . '"' . $m[1] . '>' . $m[2] . '</h2>';
	}, $html );
	return array( $html, count( $found ) > 1 ? $found : array() );
}
