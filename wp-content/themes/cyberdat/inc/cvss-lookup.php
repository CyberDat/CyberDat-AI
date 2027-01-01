<?php
/**
 * CVSS scores of one CVE for the calculator: GET /wp-json/cyberdat/v1/cvss?cve=CVE-2026-1234.
 *
 * Accepts a CVE number and nothing else. First the local CVE index (tables of the Research plugin, when they are
 * there), then the official record: the CVE Program list and NVD, two fixed addresses built from the number. The
 * answer is kept, only one official lookup runs at a time, and their number is limited. Every score is returned with
 * its version and its source; none is chosen or calculated here. Works on staging and production, with or without
 * the plugins.
 */
defined( 'ABSPATH' ) || exit;

const CYBERDAT_CVSS_PER_MINUTE  = 10;   // Official lookups of the whole site.
const CYBERDAT_CVSS_PER_DAY     = 600;
const CYBERDAT_CVSS_PER_VISITOR = 15;   // Official lookups of one address in ten minutes.

function cyberdat_cvss_cve( $value ) {
	return is_string( $value ) && preg_match( '/^CVE-(?:1999|2\d{3})-\d{4,12}$/D', $value ) ? $value : null;
}

/** The two addresses an official lookup may read. */
function cyberdat_cvss_urls( $cve ) {
	[ , $year, $number ] = explode( '-', $cve );
	return array(
		'cve' => 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/' . $year . '/' . substr( $number, 0, -3 ) . 'xxx/' . $cve . '.json',
		'nvd' => 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' . $cve,
	);
}

/** Pages for people, named next to the scores. */
function cyberdat_cvss_pages( $cve ) {
	return array(
		array( 'name' => 'CVE Program', 'url' => 'https://www.cve.org/CVERecord?id=' . $cve ),
		array( 'name' => 'NVD', 'url' => 'https://nvd.nist.gov/vuln/detail/' . $cve ),
	);
}

function cyberdat_cvss_source_name( $identifier, $fallback = '' ) {
	static $names = null;
	if ( null === $names ) {
		$names = json_decode( (string) file_get_contents( __DIR__ . '/cvss-sources.json' ), true )['names'] ?? array();
	}
	$known = $names[ substr( hash( 'sha256', strtolower( trim( (string) $identifier ) ) ), 0, 16 ) ] ?? '';
	return '' !== $known ? $known : cyberdat_cvss_text( '' !== $fallback ? $fallback : $identifier, 120 );
}

function cyberdat_cvss_text( $value, $max ) {
	$value = is_string( $value ) ? trim( preg_replace( '/[\x00-\x1F\x7F]+/', ' ', wp_check_invalid_utf8( $value, true ) ) ) : '';
	return mb_substr( $value, 0, $max );
}

/** One published score, or null when it is not one: a wrong entry is left out, never repaired. */
function cyberdat_cvss_row( $version, $score, $severity, $vector, $source, $role ) {
	$shape = array( '2.0' => '~^AV:[LAN]/AC:[HML]/Au:[MSN]/[A-Za-z0-9:/]+$~D', '3.0' => '~^CVSS:3\.0/[A-Z:/]+$~D', '3.1' => '~^CVSS:3\.1/[A-Z:/]+$~D', '4.0' => '~^CVSS:4\.0/[A-Za-z:/]+$~D' );
	if ( ! isset( $shape[ $version ] ) || ( ! is_int( $score ) && ! is_float( $score ) ) || $score < 0 || $score > 10 || ! is_string( $vector ) || strlen( $vector ) > 300 || '' === $source ) {
		return null;
	}
	$vector = trim( $vector, " \t\n\r()" );
	if ( ! preg_match( $shape[ $version ], $vector ) ) {
		return null;
	}
	$severity = is_string( $severity ) ? ucfirst( strtolower( $severity ) ) : '';
	return array( 'version' => $version, 'score' => round( (float) $score, 1 ), 'severity' => in_array( $severity, array( 'None', 'Low', 'Medium', 'High', 'Critical' ), true ) ? $severity : null, 'vector' => $vector, 'source' => $source, 'role' => $role );
}

/** Same version, vector, score and source published twice is one score. Newest version first, then the source as named. */
function cyberdat_cvss_rows( $rows ) {
	$out = array();
	foreach ( array_filter( $rows ) as $row ) {
		$key = strtolower( implode( '|', array( $row['version'], $row['vector'], $row['score'], $row['source'] ) ) );
		if ( ! isset( $out[ $key ] ) || '' === $out[ $key ]['role'] ) { $out[ $key ] = $row; }
	}
	uasort( $out, static fn( $a, $b ) => strcmp( $b['version'], $a['version'] ) ?: strcasecmp( $a['source'], $b['source'] ) ?: strcmp( $a['vector'], $b['vector'] ) );
	return array_slice( array_values( $out ), 0, 40 );
}

function cyberdat_cvss_role( $identifier ) {
	return array( 'nvd@nist.gov' => 'nvd', '134c704f-9b21-4f2e-91b3-4a467353bcc0' => 'cisa' )[ strtolower( trim( (string) $identifier ) ) ] ?? '';
}

/** The local index: rows, or null when it does not hold this CVE. */
function cyberdat_cvss_local( $cve ) {
	global $wpdb;
	$table = $wpdb->prefix . 'cdra_items';
	if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) !== $table ) {
		return null;
	}
	$item = $wpdb->get_row( $wpdb->prepare( "SELECT payload, last_seen FROM {$table} WHERE source = 'nvd' AND source_key = %s AND active = 1", hash( 'sha256', $cve ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- own table name
	$data = $item ? json_decode( $item['payload'], true ) : null;
	if ( ! is_array( $data ) || ( $data['source_id'] ?? '' ) !== $cve ) {
		return null;
	}
	$rows = array();
	foreach ( array_merge( (array) ( $data['assessments'] ?? array() ), array( $data['assessment'] ?? null ) ) as $a ) {
		if ( is_array( $a ) ) {
			$rows[] = cyberdat_cvss_row( $a['version'] ?? '', $a['score'] ?? null, $a['source_severity'] ?? ( $a['severity'] ?? null ), $a['vector'] ?? null, cyberdat_cvss_source_name( $a['source'] ?? '' ), cyberdat_cvss_role( $a['source'] ?? '' ) );
		}
	}
	return array( 'rows' => cyberdat_cvss_rows( $rows ), 'checked' => substr( (string) $item['last_seen'], 0, 10 ) );
}

/** [state, rows]: "found" (the record is there, rows may be empty), "missing", "rejected" or "error". */
function cyberdat_cvss_read_cve( $data, $cve ) {
	if ( ! is_array( $data ) || ( $data['cveMetadata']['cveId'] ?? '' ) !== $cve ) { return array( 'error', array() ); }
	if ( 'REJECTED' === ( $data['cveMetadata']['state'] ?? '' ) ) { return array( 'rejected', array() ); }
	$rows = array();
	$cna  = $data['containers']['cna'] ?? array();
	$adp  = $data['containers']['adp'] ?? array();
	foreach ( array_merge( array( array( $cna, 'cna' ) ), array_map( static fn( $a ) => array( $a, '' ), is_array( $adp ) ? array_values( $adp ) : array() ) ) as [ $container, $role ] ) {
		if ( ! is_array( $container ) || ! is_array( $container['metrics'] ?? null ) ) { continue; }
		$id   = (string) ( $container['providerMetadata']['orgId'] ?? '' );
		$name = cyberdat_cvss_source_name( $id, (string) ( $container['providerMetadata']['shortName'] ?? '' ) );
		foreach ( $container['metrics'] as $metric ) {
			foreach ( array( 'cvssV4_0' => '4.0', 'cvssV3_1' => '3.1', 'cvssV3_0' => '3.0', 'cvssV2_0' => '2.0' ) as $key => $version ) {
				$m = is_array( $metric ) ? ( $metric[ $key ] ?? null ) : null;
				if ( is_array( $m ) ) { $rows[] = cyberdat_cvss_row( $version, $m['baseScore'] ?? null, $m['baseSeverity'] ?? null, $m['vectorString'] ?? null, $name, '' !== $role ? $role : cyberdat_cvss_role( $id ) ); }
			}
		}
	}
	return array( 'found', $rows );
}

function cyberdat_cvss_read_nvd( $data, $cve ) {
	if ( ! is_array( $data ) || ! is_array( $data['vulnerabilities'] ?? null ) ) { return array( 'error', array() ); }
	if ( ! $data['vulnerabilities'] ) { return array( 'missing', array() ); }
	$record = $data['vulnerabilities'][0]['cve'] ?? null;
	if ( ! is_array( $record ) || ( $record['id'] ?? '' ) !== $cve ) { return array( 'error', array() ); }
	if ( 'Rejected' === ( $record['vulnStatus'] ?? '' ) ) { return array( 'rejected', array() ); }
	$rows = array();
	$cna  = strtolower( (string) ( $record['sourceIdentifier'] ?? '' ) );
	foreach ( array( 'cvssMetricV40' => '4.0', 'cvssMetricV31' => '3.1', 'cvssMetricV30' => '3.0', 'cvssMetricV2' => '2.0' ) as $key => $version ) {
		foreach ( is_array( $record['metrics'][ $key ] ?? null ) ? $record['metrics'][ $key ] : array() as $metric ) {
			$m      = is_array( $metric ) ? ( $metric['cvssData'] ?? null ) : null;
			$source = is_array( $metric ) ? (string) ( $metric['source'] ?? '' ) : '';
			if ( is_array( $m ) ) { $rows[] = cyberdat_cvss_row( $version, $m['baseScore'] ?? null, $m['baseSeverity'] ?? ( $metric['baseSeverity'] ?? null ), $m['vectorString'] ?? null, cyberdat_cvss_source_name( $source ), cyberdat_cvss_role( $source ) ?: ( '' !== $cna && strtolower( $source ) === $cna ? 'cna' : '' ) ); }
		}
	}
	return array( 'found', $rows );
}

/** One GET to a fixed address. The tag lets the staging network gate recognise this lookup (deploy/calculator-and-news/gate_patch.py). */
function cyberdat_cvss_fetch( $url, $headers = array() ) {
	$r    = wp_safe_remote_get( $url, array( 'timeout' => 7, 'redirection' => 0, 'sslverify' => true, 'reject_unsafe_urls' => true, 'limit_response_size' => 6291456, 'headers' => array( 'Accept' => 'application/json' ) + $headers, 'user-agent' => 'CyberDat-CVSS/1.0', 'cyberdat_cvss_lookup' => true ) );
	$code = is_wp_error( $r ) ? 0 : (int) wp_remote_retrieve_response_code( $r );
	return array( $code, 200 === $code ? json_decode( wp_remote_retrieve_body( $r ), true, 128 ) : null );
}

/** Counts one official lookup, or says no. Runs inside the lock, so the numbers are exact. */
function cyberdat_cvss_allowed( $now ) {
	$q   = get_option( 'cyberdat_cvss_quota' );
	$q   = is_array( $q ) ? $q : array();
	$day = gmdate( 'Y-m-d', $now );
	$min = intdiv( $now, 60 );
	$n   = ( $q['minute'][0] ?? 0 ) === $min ? (int) $q['minute'][1] : 0;
	$d   = ( $q['day'][0] ?? '' ) === $day ? (int) $q['day'][1] : 0;
	if ( $n >= CYBERDAT_CVSS_PER_MINUTE || $d >= CYBERDAT_CVSS_PER_DAY ) { return false; }
	// Behind a proxy every visitor has its private address: then only the limits of the whole site count.
	$ip = filter_var( $_SERVER['REMOTE_ADDR'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	if ( $ip ) {
		$key = 'cyberdat_cvss_v_' . substr( hash_hmac( 'sha256', $ip, wp_salt( 'nonce' ) ), 0, 20 );
		$own = get_transient( $key );
		$own = is_array( $own ) && $own[0] > $now ? $own : array( $now + 600, 0 );
		if ( $own[1] >= CYBERDAT_CVSS_PER_VISITOR ) { return false; }
		set_transient( $key, array( $own[0], $own[1] + 1 ), max( 1, $own[0] - $now ) );
		if ( function_exists( 'cyberdat_forget_at' ) ) { cyberdat_forget_at( $own[0] ); } // Deleted when the ten minutes are over.
	}
	update_option( 'cyberdat_cvss_quota', array( 'minute' => array( $min, $n + 1 ), 'day' => array( $day, $d + 1 ) ), false );
	return true;
}

/** The official record, kept for a day (an hour when nothing was found). Status "busy" means: ask again shortly. */
function cyberdat_cvss_official( $cve ) {
	global $wpdb;
	$key  = 'cyberdat_cvss_' . $cve;
	$kept = get_transient( $key );
	if ( is_array( $kept ) ) { return $kept; }
	$lock = 'cyberdat_cvss_' . substr( md5( DB_NAME . $wpdb->prefix ), 0, 12 );
	if ( '1' !== (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 8)', $lock ) ) ) { return array( 'status' => 'busy' ); }
	try {
		wp_cache_delete( $key, 'transient' );
		$kept = get_transient( $key ); // Another request may have stored it while this one waited.
		if ( is_array( $kept ) ) { return $kept; }
		$now = time();
		if ( ! cyberdat_cvss_allowed( $now ) ) { return array( 'status' => 'busy' ); }
		$urls   = cyberdat_cvss_urls( $cve );
		$nvdkey = function_exists( 'cyberdat_nvd_key' ) ? cyberdat_nvd_key() : '';
		[ $code, $data ] = cyberdat_cvss_fetch( $urls['cve'] );
		[ $cve_state, $rows ] = 404 === $code ? array( 'missing', array() ) : cyberdat_cvss_read_cve( $data, $cve );
		[ $code, $data ] = cyberdat_cvss_fetch( $urls['nvd'], '' !== $nvdkey ? array( 'apiKey' => $nvdkey ) : array() );
		[ $nvd_state, $more ] = 404 === $code ? array( 'missing', array() ) : cyberdat_cvss_read_nvd( $data, $cve );
		$rows   = cyberdat_cvss_rows( array_merge( $rows, $more ) );
		$states = array( $cve_state, $nvd_state );
		$status = in_array( 'rejected', $states, true ) ? 'rejected' : ( $rows ? 'found' : ( in_array( 'found', $states, true ) ? 'no_score' : ( in_array( 'error', $states, true ) ? 'unavailable' : 'no_record' ) ) );
		$silent = array_values( array_filter( array( 'error' === $cve_state ? 'CVE Program' : '', 'error' === $nvd_state ? 'NVD' : '' ) ) );
		$out    = array( 'status' => $status, 'from' => 'official', 'checked' => gmdate( 'Y-m-d', $now ), 'silent' => $silent, 'assessments' => 'rejected' === $status ? array() : $rows );
		set_transient( $key, $out, 'unavailable' === $status ? 60 : ( $silent ? 600 : ( 'found' === $status ? DAY_IN_SECONDS : HOUR_IN_SECONDS ) ) );
		return $out;
	} finally {
		$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
	}
}

function cyberdat_cvss_lookup( $cve ) {
	$local = cyberdat_cvss_local( $cve );
	if ( $local && $local['rows'] ) {
		$out = array( 'status' => 'found', 'from' => 'cyberdat', 'checked' => $local['checked'], 'silent' => array(), 'assessments' => $local['rows'] );
	} else {
		$out = cyberdat_cvss_official( $cve );
		// Our index knows the CVE and has no score, and the official records did not answer: that is what we can say.
		if ( $local && 'unavailable' === $out['status'] ) { $out = array( 'status' => 'no_score', 'from' => 'cyberdat', 'checked' => $local['checked'], 'silent' => $out['silent'], 'assessments' => array() ); }
	}
	return array( 'cve' => $cve ) + $out + array( 'from' => 'official', 'checked' => null, 'silent' => array(), 'assessments' => array() ) + array( 'pages' => cyberdat_cvss_pages( $cve ) );
}

/** Public and read-only: the answer holds nothing but published CVE data. */
function cyberdat_cvss_routes() {
	register_rest_route( 'cyberdat/v1', '/cvss', array(
		'methods'             => 'GET',
		'permission_callback' => '__return_true',
		'args'                => array( 'cve' => array( 'type' => 'string', 'required' => true, 'validate_callback' => static fn( $v ) => null !== cyberdat_cvss_cve( $v ) ) ),
		'callback'            => static function ( $request ) {
			$out      = cyberdat_cvss_lookup( $request['cve'] );
			$response = new WP_REST_Response( $out, 'busy' === $out['status'] ? 429 : 200 );
			$response->header( 'Cache-Control', 'no-store' );
			$response->header( 'X-Robots-Tag', 'noindex' );
			if ( 'busy' === $out['status'] ) { $response->header( 'Retry-After', '60' ); }
			return $response;
		},
	) );
}
add_action( 'rest_api_init', 'cyberdat_cvss_routes' );
