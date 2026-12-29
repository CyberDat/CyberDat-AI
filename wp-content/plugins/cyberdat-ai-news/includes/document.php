<?php
/**
 * The document of one story: plain text fields, no HTML. Pure functions, no database.
 *
 * type, format (article|card), short_version[3], sections{key: paragraphs[]}, key_facts{field: value},
 * numbers{caption, by, unit, rows[{label, value, amount}]}, commands, sources[{publisher, title, url, published, role}],
 * and only when a word is explained: term{name, text}
 */
defined( 'ABSPATH' ) || exit;

const CDAN_TERM_LENGTH = 320;

/** Types with their own sections (after the common ones) and the facts their side card may show. */
function cdan_types() {
	return array(
		'model_release' => array( 'label' => 'New model', 'sections' => array( 'the_numbers' => 'The numbers', 'how_to_try' => 'How to try it' ), 'facts' => array( 'Model', 'Maker', 'Size', 'Context', 'Price', 'License', 'Available on', 'Released', 'Runs locally' ) ),
		'product'       => array( 'label' => 'Product update', 'sections' => array( 'how_it_works' => 'How it works', 'how_to_try' => 'How to try it' ), 'facts' => array( 'Product', 'Maker', 'What changed', 'Works with', 'Price', 'License', 'Availability', 'Released' ) ),
		'pricing'       => array( 'label' => 'Pricing', 'sections' => array( 'changes_on_bill' => 'What changes on your bill' ), 'facts' => array( 'Product', 'Old price', 'New price', 'Effective date', 'Who is affected' ) ),
		'research'      => array( 'label' => 'Research', 'sections' => array( 'how_it_works' => 'How it works', 'the_numbers' => 'The numbers' ), 'facts' => array( 'Authors/Lab', 'Venue', 'Code released', 'Main result' ) ),
		'regulation'    => array( 'label' => 'Regulation', 'sections' => array( 'dates_that_matter' => 'Dates that matter', 'who_must_act' => 'Who must act' ), 'facts' => array( 'Law', 'Project', 'Standard', 'Statement', 'Body', 'Status', 'Next deadline' ) ),
		'hardware'      => array( 'label' => 'Hardware', 'sections' => array( 'specs' => 'Specs', 'who_it_is_for' => 'Who it is for' ), 'facts' => array( 'Product', 'Maker', 'Form factor', 'Key spec', 'Availability' ) ),
	);
}

/** Section keys and headings of a type in reading order. */
function cdan_sections( $type ) {
	return array( 'what_is_new' => 'What is new', 'why_it_matters' => 'Why it matters' ) + ( cdan_types()[ $type ]['sections'] ?? array() ) + array( 'unknowns' => 'What we don’t know yet' );
}

function cdan_source_roles() {
	return array( 'first_party' => 'first party', 'partner' => 'partner', 'research_paper' => 'research paper', 'regulator' => 'regulator', 'independent_media' => 'independent media', 'independent_benchmark' => 'independent benchmark' );
}

/** One line of plain text. Markup is not removed ("<5 ms" is text); every output escapes it. */
function cdan_line( $value ) {
	if ( ! is_scalar( $value ) ) { return ''; }
	$value = preg_replace( '/[\p{Cc}\p{Zs}]+/u', ' ', (string) $value );
	return trim( (string) $value ); // Invalid UTF-8 gives null above, so ''.
}

function cdan_lines( $values ) {
	return array_values( array_filter( array_map( 'cdan_line', is_array( $values ) ? $values : array() ), 'strlen' ) );
}

/** Any input to a complete, clean document. Unknown types, sections and facts are dropped, never guessed. */
function cdan_clean( $in ) {
	$in    = is_array( $in ) ? $in : array();
	$type  = isset( cdan_types()[ $in['type'] ?? '' ] ) ? $in['type'] : '';
	$out   = array( 'type' => $type, 'format' => 'card' === ( $in['format'] ?? '' ) ? 'card' : 'article', 'short_version' => cdan_lines( $in['short_version'] ?? array() ), 'sections' => array(), 'key_facts' => array(), 'numbers' => array(), 'commands' => '', 'sources' => array() );
	foreach ( cdan_sections( $type ) as $key => $label ) {
		$paragraphs = cdan_lines( $in['sections'][ $key ] ?? array() );
		if ( $paragraphs ) { $out['sections'][ $key ] = $paragraphs; }
	}
	foreach ( cdan_types()[ $type ]['facts'] ?? array() as $field ) {
		$value = cdan_line( $in['key_facts'][ $field ] ?? '' );
		if ( '' !== $value ) { $out['key_facts'][ $field ] = $value; }
	}
	$rows = array();
	foreach ( is_array( $in['numbers']['rows'] ?? null ) ? $in['numbers']['rows'] : array() as $row ) {
		$label = cdan_line( $row['label'] ?? '' );
		$value = cdan_line( $row['value'] ?? '' );
		if ( '' !== $label && '' !== $value && is_numeric( $row['amount'] ?? null ) && $row['amount'] >= 0 && is_finite( (float) $row['amount'] ) ) { $rows[] = array( 'label' => $label, 'value' => $value, 'amount' => (float) $row['amount'] ); }
	}
	if ( count( $rows ) > 1 ) { $out['numbers'] = array( 'caption' => cdan_line( $in['numbers']['caption'] ?? '' ), 'by' => cdan_line( $in['numbers']['by'] ?? '' ), 'unit' => 'percent' === ( $in['numbers']['unit'] ?? '' ) ? 'percent' : '', 'rows' => $rows ); }
	$commands        = is_scalar( $in['commands'] ?? '' ) ? str_replace( "\r", '', (string) ( $in['commands'] ?? '' ) ) : '';
	$out['commands'] = trim( (string) preg_replace( '/[^\P{Cc}\n\t]/u', '', $commands ) );
	foreach ( is_array( $in['sources'] ?? null ) ? $in['sources'] : array() as $source ) {
		$url   = cdan_line( $source['url'] ?? '' );
		$parts = parse_url( $url );
		$title = cdan_line( $source['title'] ?? '' );
		if ( '' === $title || ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? '' ) || empty( $parts['host'] ) || isset( $parts['user'] ) || preg_match( '/[\s<>"]/', $url ) ) { continue; }
		$out['sources'][] = array( 'publisher' => cdan_line( $source['publisher'] ?? '' ), 'title' => $title, 'url' => $url, 'published' => cdan_date( $source['published'] ?? '' ), 'role' => isset( cdan_source_roles()[ $source['role'] ?? '' ] ) ? $source['role'] : '' );
	}
	// The key exists only with an explanation, so the fingerprint of every other story stays the same.
	$term = array( 'name' => cdan_line( $in['term']['name'] ?? '' ), 'text' => cdan_line( $in['term']['text'] ?? '' ) );
	if ( '' !== $term['name'] . $term['text'] ) { $out['term'] = $term; }
	return $out;
}

/** A real calendar date as YYYY-MM-DD, else ''. */
function cdan_date( $value ) {
	return is_string( $value ) && preg_match( '/^(\d{4})-(\d\d)-(\d\d)$/D', trim( $value ), $m ) && checkdate( (int) $m[2], (int) $m[3], (int) $m[1] ) ? trim( $value ) : '';
}

/** What keeps a story from being published; an empty list means complete. */
function cdan_problems( $doc, $title, $dek ) {
	$out = array();
	if ( '' === cdan_line( $title ) ) { $out[] = 'The headline is missing.'; }
	if ( '' === cdan_line( $dek ) ) { $out[] = 'The dek (excerpt) is missing.'; }
	if ( '' === $doc['type'] ) { $out[] = 'Choose a type.'; }
	if ( 3 !== count( $doc['short_version'] ) ) { $out[] = 'The short version needs exactly three lines.'; }
	if ( ! $doc['sources'] ) { $out[] = 'At least one source with a title and an https address is needed.'; }
	if ( ! $doc['key_facts'] ) { $out[] = 'At least one key fact is needed.'; }
	if ( 'article' === $doc['format'] ) {
		foreach ( array( 'what_is_new', 'why_it_matters', 'unknowns' ) as $key ) {
			if ( empty( $doc['sections'][ $key ] ) ) { $out[] = 'An article needs the section "' . cdan_sections( $doc['type'] )[ $key ] . '".'; }
		}
	}
	if ( $doc['numbers'] && '' === $doc['numbers']['by'] ) { $out[] = 'The chart must say whose data it shows.'; }
	if ( isset( $doc['term'] ) && ( '' === $doc['term']['name'] || '' === $doc['term']['text'] ) ) { $out[] = 'An explained term needs both the term and its explanation.'; }
	if ( isset( $doc['term'] ) && mb_strlen( $doc['term']['text'] ) > CDAN_TERM_LENGTH ) { $out[] = 'The explanation of a term is one or two sentences, up to ' . CDAN_TERM_LENGTH . ' characters.'; }
	return $out;
}

/** Fingerprint of everything a reader sees. A review counts for exactly this text. */
function cdan_fingerprint( $doc, $title, $dek ) {
	return hash( 'sha256', json_encode( array( cdan_line( $title ), cdan_line( $dek ), $doc ), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ) );
}

/** The same story as plain HTML for search, feeds and themes without a template of their own. */
function cdan_html( $doc ) {
	$e    = static function ( $s ) { return str_replace( array( '[', ']' ), array( '&#91;', '&#93;' ), htmlspecialchars( $s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ) ); };
	$list = static function ( $items ) { return $items ? '<ul><li>' . implode( '</li><li>', $items ) . '</li></ul>' : ''; };
	$html = $doc['short_version'] ? '<h2>In 30 seconds</h2>' . $list( array_map( $e, $doc['short_version'] ) ) : '';
	foreach ( cdan_sections( $doc['type'] ) as $key => $label ) {
		foreach ( $doc['sections'][ $key ] ?? array() as $i => $text ) { $html .= ( 0 === $i ? '<h2>' . $e( $label ) . '</h2>' : '' ) . '<p>' . $e( $text ) . '</p>'; }
	}
	if ( $doc['key_facts'] ) {
		$facts = array();
		foreach ( $doc['key_facts'] as $field => $value ) { $facts[] = $e( $field . ': ' . $value ); }
		$html .= '<h2>Key facts</h2>' . $list( $facts );
	}
	if ( isset( $doc['term'] ) ) { $html .= '<h2>' . $e( $doc['term']['name'] ) . '</h2><p>' . $e( $doc['term']['text'] ) . '</p>'; }
	return $html . ( $doc['sources'] ? '<h2>Sources</h2>' . $list( array_map( static function ( $s ) use ( $e ) { return '<a href="' . $e( $s['url'] ) . '">' . $e( $s['title'] ) . '</a>'; }, $doc['sources'] ) ) : '' );
}
