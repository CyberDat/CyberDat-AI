<?php
/**
 * An article in the browser's own translator. The content plugin closes its whole page for a translator, because in the Content
 * Queue a correction reads the text from the page. For a reader the page is open, and only what must stay as it is keeps
 * translate="no": CVE and CWE numbers, versions, commands, names of products and companies. Works on the finished HTML, so an
 * article that came out long ago needs no change of its own.
 *
 * Inside a sentence the mark has to be a <code>: Chrome takes any other closed element for the end of the sentence and translates
 * the two halves by themselves ("old" before a product became "elderly people"). A space behind a closed element is lost, too, so
 * it stands inside; so does the one before a name that ends its text. For the eye .cd-name is nothing.
 */
defined( 'ABSPATH' ) || exit;

const CYBERDAT_AI_CAPTION = 'Illustration: AI-generated';

/** Names out of the facts and the table of an article, with the shorter forms the text uses: "FortiAnalyzer Cloud 7.6.x" is "FortiAnalyzer Cloud", too. */
function cyberdat_kept_names( $html, $names = array() ) {
	preg_match_all( '~<dt>(?:Product|Model|Maker|Project|Standard|Investigation by)</dt>\s*<dd\b[^>]*>(.*?)</dd>|<td class="cdca-article-component">(.*?)</td>~s', $html, $found, PREG_SET_ORDER );
	foreach ( $found as $m ) { $names[] = html_entity_decode( wp_strip_all_tags( end( $m ) ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ); }
	$out = array();
	foreach ( array_filter( $names, 'is_string' ) as $name ) {
		$name = trim( preg_replace( '/\s+/u', ' ', $name ) );
		foreach ( array_merge( array( $name ), preg_split( '/\s*[,;\/()]\s*|\s+(?:and|or)\s+/u', $name ) ) as $part ) {
			$out[] = $part = trim( $part );
			$part  = trim( preg_replace( '/\s+(?:v?\d+(?:\.[\dx]+)+|\d+|before|through|and earlier)\S*$/iu', '', $part ) );
			$out[] = $part;
			// The first word is a name of its own only when it is written like one: "FortiAnalyzer", not "Open".
			$first = strtok( $part, ' ' );
			if ( is_string( $first ) && preg_match( '/^\p{L}.*[\p{Lu}\d]/u', $first ) ) { $out[] = $first; }
		}
	}
	$out = array_filter( array_unique( $out ), static fn( $n ) => mb_strlen( $n ) > 1 && mb_strlen( $n ) <= 80 && preg_match( '/[\p{Lu}]/u', $n ) );
	usort( $out, static fn( $a, $b ) => strlen( $b ) <=> strlen( $a ) );
	return array_slice( $out, 0, 60 );
}

/** Marks what stays as it is in finished HTML. Text inside code or an element that is closed already is left alone. $names: plain text. */
function cyberdat_keep( $html, $names = array() ) {
	$name  = '<code class="cd-name" translate="no">';
	$html  = preg_replace( '~<span class="cd-product">([^<]*)</span>( ?)~', '<code class="cd-name cd-product" translate="no">$1$2</code>', $html ) ?? $html;
	$words = array_map( static fn( $n ) => preg_replace( '/\s+/u', '\s+', preg_quote( str_replace( array( '[', ']' ), array( '&#91;', '&#93;' ), esc_html( $n ) ), '~' ) ), $names );
	$keep  = '~(?<![\p{L}\p{N}_&#./-])(?:' . ( $words ? implode( '|', $words ) . '|' : '' ) . 'CVE-\d{4}-\d{4,}|CWE-\d+|v?\d+(?:\.\d+)+(?:\.x|[-_.]?[A-Za-z]{0,6}\d+)*(?![%\p{L}\p{N}])(?!\s(?:million|billion|trillion|percent|times)\b))(?![\p{L}\p{N}_]|\.\d) ?~u';
	$parts = preg_split( '~(<[^>]*>)~', $html, -1, PREG_SPLIT_DELIM_CAPTURE );
	$tag   = '';
	$depth = 0;
	foreach ( array_keys( $parts ) as $i ) {
		$part = $parts[ $i ];
		if ( '' === $part ) { continue; }
		if ( '<' !== $part[0] ) {
			if ( ! $depth ) { $parts[ $i ] = preg_replace( $keep, $name . '$0</code>', $part ) ?? $part; }
			continue;
		}
		if ( ! preg_match( '~^<(/?)([a-z][a-z0-9]*)\b~i', $part, $m ) ) { continue; }
		$element = strtolower( $m[2] );
		if ( $depth ) {
			if ( $element === $tag ) { $depth += '' === $m[1] ? 1 : -1; }
			if ( ! $depth && 'code' === $tag && ' ' === ( $parts[ $i + 1 ][0] ?? '' ) ) { $parts[ $i + 1 ] = '&nbsp;' . substr( $parts[ $i + 1 ], 1 ); } // a command has a background: its space stays outside
			continue;
		}
		if ( '' !== $m[1] || str_ends_with( $part, '/>' ) ) { continue; }
		$closed = str_contains( $part, ' translate="no"' );
		if ( ! $closed && in_array( $element, array( 'code', 'pre', 'kbd', 'samp' ), true ) ) {
			$parts[ $i ] = substr( $part, 0, -1 ) . ' translate="no">';
			$closed      = true;
		}
		if ( $closed ) { $tag = $element; $depth = 1; }
	}
	// A name that ends its text takes the space before it along, for the same reason.
	$html = implode( '', $parts );
	return preg_replace( '~(?<=[^\s>]) (<code class="cd-name(?: cd-product)?" translate="no">)([^<]*</code>)(?=<(?!code class="cd-name)|$)~u', '$1 $2', $html ) ?? $html;
}

/** The page of an article for a reader: open for a translator, its names kept. */
function cyberdat_readers_article( $html, $names = array() ) {
	if ( ! is_string( $html ) || '' === $html ) { return $html; }
	$html = preg_replace( '~(<article\b[^>]*?)\s+translate="no"~', '$1', $html, 1 ) ?? $html;
	return cyberdat_keep( $html, cyberdat_kept_names( $html, $names ) );
}

/** Names the frozen sources of a C2 article know. */
function cyberdat_article_names( $article ) {
	return class_exists( 'CDCA_TG_Text', false ) ? CDCA_TG_Text::names( $article['document'], $article['snapshot'] ) : array();
}

/** A title of a list with its product, versions and CVE kept. Escaped here. */
function cyberdat_kept_title( $title, $product = '' ) {
	return cyberdat_keep( esc_html( $title ), cyberdat_kept_names( '', array( $product ) ) );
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
	return is_feed() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ? preg_replace( '~(<article\b[^>]*?)\s+translate="no"~', '$1', $html, 1 ) : cyberdat_readers_article( $html );
}, 20 );
