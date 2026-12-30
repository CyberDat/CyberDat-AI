<?php
/**
 * CVSS scores in articles as links to the calculator. Only the shown page changes: the stored text stays as it is.
 * A score becomes a link when our own index holds exactly one vector (version 3.1 or 4.0) with this score for the CVE
 * of the article. In every other case it stays plain text; no other site is asked here.
 */
defined( 'ABSPATH' ) || exit;

/** "CVSS score of 9.8", "CVSS v3.1 base score: 9.8". The version is taken whole, so "CVSS 3.1" alone is no score. */
const CYBERDAT_CVSS_MENTION = '~\bCVSS(?>(?:[ -]?v?(?P<version>4\.0|3\.1|3\.0|2\.0|[234](?![.\d])))?)(?:[ :,(-]|&nbsp;|\b(?:base|severity|score|scores|rating|rated|of|is|a|an|the|at|with|was|has)\b){1,12}(?P<score>10(?:\.0)?|\d\.\d)(?!\d|\.\d)~iu';

/** CVE => rows of our own index, at most ten CVEs for one article. */
function cyberdat_cvss_article_rows( $html ) {
	preg_match_all( '~\bCVE-\d{4}-\d{4,}\b~', $html, $found );
	$rows = array();
	foreach ( array_slice( array_unique( $found[0] ), 0, 10 ) as $cve ) {
		$local        = cyberdat_cvss_local( $cve );
		$rows[ $cve ] = $local ? $local['rows'] : array();
	}
	return $rows;
}

/** The one vector behind a mentioned score, or ''. */
function cyberdat_cvss_article_vector( $rows, $cves, $version, $score ) {
	$vectors = array();
	foreach ( $cves as $cve ) {
		foreach ( $rows[ $cve ] ?? array() as $row ) {
			if ( abs( $row['score'] - (float) $score ) < 0.01 && ( '' === $version || 0 === strpos( $row['version'], $version ) ) ) { $vectors[ $row['vector'] ] = true; }
		}
	}
	return 1 === count( $vectors ) ? (string) array_key_first( $vectors ) : '';
}

function cyberdat_cvss_link_scores( $html ) {
	if ( ! is_string( $html ) || ! preg_match( CYBERDAT_CVSS_MENTION, $html ) || '' === cyberdat_cvss_page_url() ) {
		return $html;
	}
	$rows = cyberdat_cvss_article_rows( $html );
	if ( ! array_filter( $rows ) ) {
		return $html;
	}
	// Only paragraphs, list items and table cells; a text that is already a link or code keeps its form.
	return preg_replace_callback( '~<(p|li|td|dd)\b[^>]*>(?:(?!<(?:p|li|td|dd)\b).)*?</\1>~su', static function ( $block ) use ( $rows ) {
		preg_match_all( '~\bCVE-\d{4}-\d{4,}\b~', $block[0], $named );
		$cves  = $named[0] ? array_unique( $named[0] ) : array_keys( $rows );
		$parts = preg_split( '~(<a\b[^>]*>.*?</a>|<code\b[^>]*>.*?</code>|<[^>]*>)~su', $block[0], -1, PREG_SPLIT_DELIM_CAPTURE );
		if ( ! is_array( $parts ) ) { return $block[0]; }
		foreach ( $parts as $i => $part ) {
			if ( $i % 2 ) { continue; }
			$parts[ $i ] = preg_replace_callback( CYBERDAT_CVSS_MENTION, static function ( $m ) use ( $rows, $cves ) {
				$url = cyberdat_cvss_url( cyberdat_cvss_article_vector( $rows, $cves, $m['version'], $m['score'] ) );
				return '' === $url ? $m[0] : '<a class="cd-cvss-link" href="' . esc_url( $url ) . '" title="' . esc_attr__( 'Open this score in the CVSS Calculator', 'cyberdat' ) . '">' . $m[0] . '</a>';
			}, $part ) ?? $part;
		}
		return implode( '', $parts );
	}, $html ) ?? $html;
}

add_filter( 'the_content', static fn( $html ) => is_singular( 'post' ) && in_the_loop() && is_main_query() ? cyberdat_cvss_link_scores( $html ) : $html, 50 );
