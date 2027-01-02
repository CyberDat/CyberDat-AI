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

/** A description of the feed. The Research plugin cuts it after 600 characters wherever that is: then it ends with the last whole word. */
function cyberdat_feed_summary( $text ) {
	return mb_strlen( (string) $text ) < 600 ? (string) $text : cyberdat_signal_cut( $text, 599 );
}

/** "Cisco Secure Firewall": the vendor and the product, the vendor only once. */
function cyberdat_signal_name( $vendor, $product ) {
	return 0 === stripos( $product, $vendor ) ? $product : $vendor . ' ' . $product;
}

/** Remove a duplicated name or a matching technical slug, never invent a display name. */
function cyberdat_signal_clean_name( $name ) {
	$name = trim( preg_replace( '/\s+(?:up to|before|prior to|through)\s+[a-f0-9]{7,64}\b(?:\.\.\.)?/i', '', $name ) );
	$name = preg_replace_callback( '/\b([\p{Lu}\d][\p{L}\d]*(?:[ .-]+(?:(?:for|of|the)\s+)?[\p{Lu}\d][\p{L}\d]*){0,7})\s+([a-z0-9]+(?:-[a-z0-9]+)+)\b/u', static function ( $m ) {
		foreach ( preg_split( '/\s+/', $m[1] ) as $word ) {
			$word = strtolower( preg_replace( '/[^a-zA-Z0-9]/', '', $word ) );
			if ( strlen( $word ) >= 4 && str_contains( str_replace( '-', '', $m[2] ), $word ) ) { return $m[1]; }
		}
		return $m[0];
	}, $name );
	do { $old = $name; $name = preg_replace( '/\b([\p{L}\d]+)(?:\s+\1)+\b/iu', '$1', $name ); } while ( $old !== $name );
	return trim( $name );
}

/**
 * The product a description of NVD names, word for word; '' when none can be read with certainty.
 * "Acme Router before 2.1 allows ...", "... vulnerability in Acme Router allows ...", "The Acme Forms plugin for WordPress is ...".
 */
function cyberdat_signal_product( $text ) {
	$text = cyberdat_signal_clean_name( trim( preg_replace( '/\s+/u', ' ', $text ) ) );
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
		if ( preg_match( '/\b(?:resource|component|function|endpoint|handler)\s+(?:that|which)\b/u', $one ) ) { continue; } // A named resource is not a product.
		if ( preg_match( '/\p{L}\.(?!js\b|io\b)\p{Ll}/u', $one ) ) { continue; } // HtmlUtil.escapeRedirect: a function
		$one = preg_replace( '/(\p{Ll})\.\p{Lu}.*$/u', '$1', $one );            // "Apache Tomcat.Tomcat": two sentences without a space
		$one = trim( preg_replace( '/(?: (?:v?\d[\w.-]*|Versions?|before|prior|through|up|to|from|and|for|of|the))+$/u', '', $one ), " .'’-" );
		// a kind of flaw, a file, a function or a word at the start of a sentence is no product
		if ( ! preg_match( '/^\p{Lu}|^\d+\w*[A-Za-z]/u', $one ) || mb_strlen( $one ) < 3 || preg_match( '/^[\p{Lu}\d]{1,4}$/u', $one ) || preg_match( '/^(?:CVE|CWE|An?|The|In|It|This|That|These|There|Some|Certain|Multiple|Several|Versions?|Affected|All|Any|Due|When|If|By|On|Under|User|Users|Attackers?|Improper\w*|Insufficient\w*|Incorrect\w*|Inadequate|Missing|Uncontrolled|Unrestricted|Unauthenticated|Authenticated|Authorization|Authentication|Exposure|Deserialization|Use|Out|Heap|Stack|Buffer|Integer|Race|Type|Null|NULL|Denial|Server|Remote|Local|Path|Directory|Command|Code|OS|SQL|XML|XSS|SSRF|CSRF|Cross\S*|Stored|Reflected|Hard\S*|Insecure|Weak|Privilege|Information|Memory|Arbitrary|External|Double|Open|Session|Relative|Absolute|Generation|Concurrent|Observable|Execution|Permissive|Vulnerability|Security|HTTP|HTTPS|API|URL|TLS|SSL)$/u', strtok( $one, ' ' ) ) || preg_match( '/\.(?:php|js|c|cpp|h|py|java|jsp|aspx?|dll|sys|so|exe)$/i', $one ) ) { continue; }
		return cyberdat_signal_clean_name( $one );
	}
	return '';
}

/** What the flaw is good for, in the words of the source: "could allow an attacker to run code"; '' when the text does not say it. */
function cyberdat_signal_danger( $text ) {
	$text = trim( preg_replace( '/\s+/u', ' ', $text ) );
	// A missing space does not join sentences ("Forgery.This"); version dots do not split them.
	$sentences = preg_split( '/(?<=[\p{L}\d)\]])[.!?](?=\s*\p{Lu})|[.!?](?=\s*$)/u', $text, -1, PREG_SPLIT_NO_EMPTY );
	foreach ( $sentences as $sentence ) {
		foreach ( array( '/\b((?:(?:could|may|might|can|would|potentially|also|then|further|even) )*(?:allow(?:s|ed|ing)?|enabl(?:es?|ed|ing)|permits?|lets?) .+)/u', '/\b((?:(?:could|may|might|can|would|potentially|also|then|further|even) )*(?:lead(?:s|ing)? to|result(?:s|ing)? in) .+)/u', '/\b(vulnerable to .+)/u' ) as $say ) {
			if ( ! preg_match( $say, $sentence, $m ) ) { continue; }
			$danger = trim( $m[1], " 	\n.;:" );
			// An access-policy expression is not an explanation of what an attacker can do.
			if ( preg_match( '/\b(?:allow|deny) condition\b/i', $danger ) || ! preg_match( '/\b(?:attackers?|adversar\w*|users?|remote|local|arbitrary|unauthori[sz]ed|code|commands?|execution|XSS|SSRF|CSRF|injection|forgery|scripting|traversal|bypass|disclosure|denial of service|privileges?|files?|data|credentials?|accounts?|requests?|messages?)\b/i', $danger ) ) { continue; }
			// Never shorten a sentence into an unfinished phrase just to fill a row.
			if ( preg_match( '/\b(?:because|due to|since)\s+\S+$/i', $danger ) ) { continue; } // A split identifier such as re.Pattern is not a complete explanation.
			if ( mb_strlen( $danger ) > 280 || str_contains( $danger, '…' ) || preg_match( '/\.\.\.|\b(?:to|an?|the|and|or|of|with|by|in|for)$/i', $danger ) ) { continue; }
			return $danger;
		}
	}
	return '';
}

/**
 * What the home page says about a row of the feed: [product, danger] of a CVE, [title, ''] of an advisory; null when the
 * source names no product or not what the flaw is good for. A bare CVE number is never shown.
 */
function cyberdat_signal_text( $item ) {
	$title = (string) ( $item['title'] ?? '' );
	if ( 'nvd' === ( $item['source'] ?? '' ) && ! in_array( strtolower( (string) ( $item['severity'] ?? '' ) ), array( 'high', 'critical' ), true ) ) { return null; }
	if ( ! in_array( $item['source'] ?? '', array( 'kev', 'nvd' ), true ) ) {
		return '' === preg_replace( '/\bCVE-\d{4}-\d{4,}\b|[^\p{L}]/u', '', $title ) ? null : array( $title, '' );
	}
	$summary = (string) ( $item['summary'] ?? '' );
	$known   = cyberdat_signal_catalog()[ $item['cve_ids'][0] ?? $item['id'] ?? '' ] ?? null;
	$product = $known ? cyberdat_signal_clean_name( cyberdat_signal_name( $known['vendorProject'], $known['product'] ) ) : cyberdat_signal_product( $summary );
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
