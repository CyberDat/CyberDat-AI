<?php
/** Home page signals from the cached Research projection and published stories. No request, no write, no estimate. */
defined( 'ABSPATH' ) || exit;

function cyberdat_home_projection() {
	static $data = false;
	if ( false === $data ) { $data = function_exists( 'cyberdat_research_dashboard' ) ? cyberdat_research_dashboard() : null; }
	return is_array( $data ) && isset( $data['feed'], $data['chart_series'], $data['generated_at'] ) ? $data : null;
}

/** The rows of the KEV catalog by CVE: vendor and product as CISA names them. */
function cyberdat_signal_catalog() {
	static $rows = null;
	if ( null === $rows ) {
		$view = function_exists( 'cyberdat_kev_view' ) ? cyberdat_kev_view() : null;
		$rows = array_column( $view['cache']['catalog']['vulnerabilities'] ?? array(), null, 'cveID' );
	}
	return $rows;
}

/** Text cut at a word, never in the middle of one. */
function cyberdat_signal_cut( $text, $most ) {
	$text = trim( preg_replace( '/\s+/u', ' ', $text ), " \t\n,;:." );
	return mb_strlen( $text ) <= $most ? $text : rtrim( preg_replace( '/\s+\S*$/u', '', mb_substr( $text, 0, $most ) ), ' ,;:.(' ) . '…';
}

/** "Cisco Secure Firewall": the vendor and the product, the vendor only once. */
function cyberdat_signal_name( $vendor, $product ) {
	return 0 === stripos( $product, $vendor ) ? $product : $vendor . ' ' . $product;
}

/**
 * The product a description of NVD names, word for word; '' when none can be read with certainty.
 * "Acme Router before 2.1 allows ...", "... vulnerability in Acme Router allows ...", "The Acme Forms plugin for WordPress is ...".
 */
function cyberdat_signal_product( $text ) {
	$text = trim( preg_replace( '/\s+/u', ' ', $text ) );
	if ( preg_match( '/^In the (Linux kernel)\b/i', $text, $m ) ) { return 'Linux kernel'; }
	if ( preg_match( '/^The ([\p{Lu}\d][^.,]{2,70}? (?:plugin|theme) for WordPress)\b/u', $text, $m ) ) { return trim( $m[1] ); }
	$word = '[\p{Lu}\d][\p{L}\d+&\'’.-]*';
	$name = '(' . $word . '(?: (?:(?:for|of|and|the) )?' . $word . '){0,5})';
	$stop = '(?=\s(?:versions?|before|prior|through|up|v?\d|from|is|are|was|were|has|have|contains?|allows?|could|may|does|do|did|fails?|when|where|which|that|and|via|on|if|due|because)\b|\s?(?:,(?! \p{Lu})|[;(:]|\.(?:\s|$))|$)';
	$kinds = '(?:vulnerabilit(?:y|ies)|flaws?|issues?|bugs?|weakness|overflow|injection|scripting|traversal|bypass|forgery|disclosure|execution|escalation|validation|authorization|authentication|control|access|check|read|write|free|deserialization|upload|neutralization|credentials)';
	$parts = '(?:component|feature|interface|module|engine|service|parser|functionality|server|part|management|parsing|API|utilities|code|console|library|driver|daemon)';
	$found = array();
	if ( preg_match( '/^[^.]*?\b' . $parts . '(?: \([^)]*\))? of (?:the )?' . $name . $stop . '/u', $text, $m ) ) { $found[] = $m[1]; }
	// At the start of the text a verb or a version has to follow; behind a single plain word a version, or "contains": "Exploitation could allow" names nobody.
	if ( preg_match( '/^(?:The )?' . $name . $stop . '(?=(.{0,12}))/u', $text, $m ) && preg_match( '/^\s[\p{L}\d]/u', $m[2] ) && ( ! preg_match( '/^\p{Lu}\p{Ll}+$/u', $m[1] ) || preg_match( '/^\s(?:versions?|before|prior|through|up to|v?\d|contains?)\b/', $m[2] ) ) ) { $found[] = $m[1]; }
	if ( preg_match_all( '/\b' . $kinds . '\b[^.]{0,40}?\b(?:in|affects|affecting) (?:the )?' . $name . $stop . '/iu', $text, $m ) ) { $found = array_merge( $found, $m[1] ); }
	foreach ( $found as $one ) {
		if ( preg_match( '/\p{L}\.(?!js\b|io\b)\p{Ll}/u', $one ) ) { continue; } // HtmlUtil.escapeRedirect: a function
		$one = preg_replace( '/(\p{Ll})\.\p{Lu}.*$/u', '$1', $one );            // "Apache Tomcat.Tomcat": two sentences without a space
		$one = trim( preg_replace( '/(?: (?:v?\d[\w.-]*|Versions?|and|for|of|the))+$/u', '', $one ), " .'’-" );
		// a kind of flaw, a file, a function or a word at the start of a sentence is no product
		if ( ! preg_match( '/^\p{Lu}|^\d+\w*[A-Za-z]/u', $one ) || mb_strlen( $one ) < 3 || preg_match( '/^[\p{Lu}\d]{1,4}$/u', $one ) || preg_match( '/^(?:CVE|CWE|An?|The|In|It|This|That|These|There|Some|Certain|Multiple|Several|Versions?|Affected|All|Any|Due|When|If|By|On|Under|User|Users|Attackers?|Improper\w*|Insufficient\w*|Incorrect\w*|Inadequate|Missing|Uncontrolled|Unrestricted|Unauthenticated|Authenticated|Authorization|Authentication|Exposure|Deserialization|Use|Out|Heap|Stack|Buffer|Integer|Race|Type|Null|NULL|Denial|Server|Remote|Local|Path|Directory|Command|Code|OS|SQL|XML|XSS|SSRF|CSRF|Cross\S*|Stored|Reflected|Hard\S*|Insecure|Weak|Privilege|Information|Memory|Arbitrary|External|Double|Open|Session|Relative|Absolute|Generation|Concurrent|Observable|Execution|Permissive|Vulnerability|Security|HTTP|HTTPS|API|URL|TLS|SSL)$/u', strtok( $one, ' ' ) ) || preg_match( '/\.(?:php|js|c|cpp|h|py|java|jsp|aspx?|dll|sys|so|exe)$/i', $one ) ) { continue; }
		return $one;
	}
	return '';
}

/** What the flaw is good for, in the words of the source: "could allow an attacker to run code"; '' when the text does not say it. */
function cyberdat_signal_danger( $text ) {
	$text = trim( preg_replace( '/\s+/u', ' ', $text ) );
	foreach ( array( '/\b((?:(?:could|may|might|can|would|potentially|also|then|further|even) )*(?:allow(?:s|ed|ing)?|enabl(?:es?|ed|ing)|permits?|lets?) (?:(?!\. ).)+)/u', '/\b((?:(?:could|may|might|can|would|potentially|also|then|further|even) )*(?:lead(?:s|ing)? to|result(?:s|ing)? in) (?:(?!\. ).)+)/u', '/\b(vulnerable to (?:(?!\. ).)+)/u' ) as $say ) {
		if ( preg_match( $say, $text, $m ) ) { return cyberdat_signal_cut( $m[1], 118 ); }
	}
	return '';
}

/**
 * What the home page says about a row of the feed: [product, danger] of a CVE, [title, ''] of an advisory; null when the
 * source names no product or not what the flaw is good for. A bare CVE number is never shown.
 */
function cyberdat_signal_text( $item ) {
	$title = (string) ( $item['title'] ?? '' );
	if ( ! in_array( $item['source'] ?? '', array( 'kev', 'nvd' ), true ) ) {
		return '' === preg_replace( '/\bCVE-\d{4}-\d{4,}\b|[^\p{L}]/u', '', $title ) ? null : array( $title, '' );
	}
	$summary = (string) ( $item['summary'] ?? '' );
	$known   = cyberdat_signal_catalog()[ $item['cve_ids'][0] ?? $item['id'] ?? '' ] ?? null;
	$product = $known ? cyberdat_signal_name( $known['vendorProject'], $known['product'] ) : cyberdat_signal_product( $summary );
	$danger  = cyberdat_signal_danger( $summary );
	if ( '' === $danger && $known ) { $danger = trim( str_ireplace( array( $known['vendorProject'], $known['product'] ), '', preg_replace( '/ Vulnerability$/', '', $known['vulnerabilityName'] ) ) ); }
	return '' === $product || '' === $danger ? null : array( $product, $danger );
}

/** The latest signal of Threat Pulse, with the same words. */
function cyberdat_home_pulse_signal( $feed, $now ) {
	$rows = array();
	foreach ( $feed as $item ) {
		$text = cyberdat_signal_text( $item );
		if ( $text ) { $rows[] = array_merge( $item, array( 'title' => implode( ': ', array_filter( $text ) ) ) ); }
	}
	return cyberdat_pulse_signal( $rows, $now );
}

/**
 * The signals of the home page: what CISA lists as exploited first, then the newest. $per_kind of every kind, so that one
 * busy source cannot push the others out. Of the many new CVEs only those rated Critical or High, or listed in KEV, and only
 * when their text names the product and says what the flaw is good for: every word stands in the source.
 * Row: kind, label, title (the product, or the title of an advisory or story), danger, url, time, exploited, first (the newest
 * of its kind: a phone shows only these).
 */
function cyberdat_home_signals( $per_kind = 2 ) {
	$data  = cyberdat_home_projection();
	$names = function_exists( 'cdra_sources' ) ? cdra_sources() : array();
	$rows  = array();
	foreach ( $data['feed'] ?? array() as $item ) {
		$time = strtotime( ( $item['published'] ?? '' ) . ' UTC' );
		if ( ! $time || $time > $data['generated_at'] || empty( $item['title'] ) || ! preg_match( '~^https://~i', $item['url'] ?? '' ) ) { continue; }
		$source = $item['source'];
		$listed = 'kev' === $source || ! empty( $item['kev'] );
		if ( 'nvd' === $source && ! $listed && ! in_array( $item['severity'], array( 'Critical', 'High' ), true ) ) { continue; }
		$text = cyberdat_signal_text( $item );
		if ( ! $text ) { continue; }
		list( $title, $danger ) = $text;
		$kind = 'kev' === $source ? 'kev' : ( 'nvd' === $source ? 'cve' : 'advisory' );
		if ( 'kev' === $kind ) {
			$label = __( 'Added to CISA KEV', 'cyberdat' );
		} elseif ( 'cve' === $kind ) {
			/* translators: %s: CVSS severity, for example Critical. */
			$label = sprintf( __( 'New CVE · %s', 'cyberdat' ), $item['severity'] );
		} else {
			$label = $names[ $source ]['name'] ?? __( 'Advisory', 'cyberdat' );
		}
		$rows[] = array( 'kind' => $kind, 'label' => $label, 'title' => $title, 'danger' => $danger, 'url' => $item['url'], 'time' => $time, 'exploited' => $listed );
	}
	foreach ( cyberdat_stories( $per_kind ) as $story ) {
		$rows[] = array( 'kind' => 'story', 'label' => __( 'Published on CyberDat', 'cyberdat' ), 'title' => get_the_title( $story ), 'danger' => '', 'url' => get_permalink( $story ), 'time' => (int) get_post_time( 'U', true, $story ), 'exploited' => false );
	}
	usort( $rows, static function ( $a, $b ) {
		return ( $b['exploited'] <=> $a['exploited'] ) ?: ( $b['time'] <=> $a['time'] ) ?: strcmp( $a['url'], $b['url'] );
	} );
	$out  = array();
	$used = array();
	$seen = array();
	foreach ( $rows as $row ) {
		if ( isset( $seen[ $row['kind'] . $row['title'] . $row['danger'] ] ) ) { continue; } // the same product with the same danger is one line
		$seen[ $row['kind'] . $row['title'] . $row['danger'] ] = true;
		$used[ $row['kind'] ] = ( $used[ $row['kind'] ] ?? 0 ) + 1;
		$row['first'] = 1 === $used[ $row['kind'] ];
		if ( $used[ $row['kind'] ] <= $per_kind ) { $out[] = $row; }
	}
	return $out;
}

/** The last $days of the projection's two daily series, [date => [nvd, kev]]; null without a complete window. */
function cyberdat_home_timeline( $days = 14 ) {
	$series = cyberdat_home_projection()['chart_series'] ?? array();
	$nvd    = array_slice( $series['nvd'] ?? array(), -$days, null, true );
	$kev    = array_slice( $series['kev'] ?? array(), -$days, null, true );
	if ( count( $nvd ) !== $days || array_keys( $nvd ) !== array_keys( $kev ) || 0 === array_sum( $nvd ) + array_sum( $kev ) ) { return null; }
	$out = array();
	foreach ( $nvd as $date => $count ) { $out[ $date ] = array( 'nvd' => (int) $count, 'kev' => (int) $kev[ $date ] ); }
	return $out;
}
