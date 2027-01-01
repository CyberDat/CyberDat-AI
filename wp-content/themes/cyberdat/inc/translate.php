<?php
/**
 * An article in the browser's own translator. The content plugin closes its whole page for a translator, because in the Content
 * Queue a correction reads the text from the page. For a reader the page is open. Sentences and headlines carry no mark at all:
 * Chrome translates them best when nothing in them is closed, and it leaves names, versions and CVE alone by itself. Closed are only
 * commands and cells that are nothing but a name, a version or a number. Works on the finished HTML, so an article that came out
 * long ago needs no change of its own.
 */
defined( 'ABSPATH' ) || exit;

const CYBERDAT_AI_CAPTION = 'Illustration: AI-generated';

/** An approved article says that AI wrote it. Drafts have other words and stay as they are, and nothing is said twice. */
function cyberdat_written_with_ai( $html ) {
	return preg_replace( '~(<p class="(?:cdca-article-review|ai-article__by)">[^<]*)(?<!Written with AI · )(?=Reviewed by a human editor)~u', '$1Written with AI · ', $html, 1 ) ?? $html;
}

/** The page of an article for a reader: open for a translator, except its commands and the cells with names, versions and numbers. */
function cyberdat_readers_article( $html ) {
	if ( ! is_string( $html ) || '' === $html ) { return $html; }
	foreach ( array(
		'~(<article\b[^>]*?)\s+translate="no"~'                                                          => array( '$1', 1 ),
		'~<(?:pre|code)\b(?![^>]*\stranslate=)~'                                                         => array( '$0 translate="no"', -1 ),
		// A translator loses the space behind a closed element.
		'~</code> (?=\S)~'                                                                              => array( '</code>&nbsp;', -1 ),
		'~<td class="cdca-article-component"(?=>)|<td class="cdca-article-(?:vulnerable|fixed)"(?=>[^<]*\d)~' => array( '$0 translate="no"', -1 ),
		'~<dt>(?:CVE|CWE|Weakness|Product|Model|Fixed in)</dt>\s*<dd\b(?![^>]*\stranslate=)~'              => array( '$0 translate="no"', -1 ),
	) as $find => list( $put, $most ) ) { $html = preg_replace( $find, $put, $html, $most ) ?? $html; }
	return cyberdat_written_with_ai( $html );
}

/** Whether a picture was made by the image model: its caption says so. The words stand in the grey line of the article, not below the picture. */
function cyberdat_is_ai_picture( $id ) {
	return $id && CYBERDAT_AI_CAPTION === trim( wp_strip_all_tags( (string) wp_get_attachment_caption( $id ) ) );
}

/** The stored page of a C2 article, wherever WordPress itself shows it (feed, REST): the same words as on its page. */
add_filter( 'the_content', static function ( $html ) {
	if ( ! is_string( $html ) || ! str_contains( $html, 'class="cdca-article' ) || is_admin() ) { return $html; }
	$count = 0;
	$html  = preg_replace( '~<figcaption>' . preg_quote( CYBERDAT_AI_CAPTION, '~' ) . '</figcaption>~', '', $html, -1, $count ) ?? $html;
	if ( $count && ! str_contains( $html, 'AI illustration' ) ) {
		$html = preg_replace( '~(<p class="cdca-article-review">CyberDat Editorial · [^<·]*[^<·\s])~u', '$1 · AI illustration', $html, 1 ) ?? $html;
	}
	return is_feed() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ? cyberdat_written_with_ai( preg_replace( '~(<article\b[^>]*?)\s+translate="no"~', '$1', $html, 1 ) ?? $html ) : cyberdat_readers_article( $html );
}, 20 );
