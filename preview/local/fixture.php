<?php
/** Research projection for the local stand, built by the plugin's own model function. Prints JSON. */
define( 'ABSPATH', __DIR__ );
require '/plugins/cyberdat-research/includes/analytics.php';
$kev = json_decode( gzdecode( base64_decode( file_get_contents( '/preview/kev/official-snapshot.json.gz.b64' ) ) ), true, 32, JSON_INVALID_UTF8_SUBSTITUTE );
// CD_LOCAL_NOW=today moves every date to the present, so that "3 h ago" and the last days can be looked at.
$snapshot_day = strtotime( '2026-11-08 06:00:00 UTC' );
$now   = 'today' === getenv( 'CD_LOCAL_NOW' ) ? time() : $snapshot_day;
$shift = intdiv( $now, 86400 ) - intdiv( $snapshot_day, 86400 );
foreach ( $kev['vulnerabilities'] as &$entry ) { $entry['dateAdded'] = gmdate( 'Y-m-d', strtotime( $entry['dateAdded'] . ' UTC' ) + $shift * 86400 ); }
unset( $entry );
usort( $kev['vulnerabilities'], static fn( $a, $b ) => strcmp( $b['dateAdded'], $a['dateAdded'] ) ?: strcmp( $b['cveID'], $a['cveID'] ) );
$rows = array();
foreach ( $kev['vulnerabilities'] as $v ) {
	$rows[] = array( 'source' => 'kev', 'source_id' => $v['cveID'], 'canonical_url' => 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'published' => $v['dateAdded'] . ' 00:00:00', 'source_updated' => null, 'title' => $v['vulnerabilityName'], 'summary' => $v['shortDescription'], 'assessment' => null, 'cve_ids' => array( $v['cveID'] ), 'kev_confirmed' => 1, 'cisa_original' => $v );
}
$per_day = array( 41, 62, 38, 77, 54, 69, 58, 83, 74, 50, 91, 64, 79, 33 );
$scores  = array( 9.8, 8.1, 7.5, 6.5, 5.4, 6.1, 3.7, null, 7.8, 4.3 );
// The vector of each score; 4.3 has none, so it stays plain text on the page.
$vectors = array( '9.8' => 'N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', '8.1' => 'N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', '7.5' => 'N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', '6.5' => 'N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', '5.4' => 'N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N', '6.1' => 'N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', '3.7' => 'N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N', '7.8' => 'L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' );
$n = 0;
foreach ( $per_day as $i => $count ) {
	for ( $k = 0; $k < $count; $k++ ) {
		$score = $scores[ $n % 10 ];
		$rows[] = array( 'source' => 'nvd', 'source_id' => sprintf( 'CVE-2026-9%05d', ++$n ), 'canonical_url' => 'https://nvd.nist.gov/', 'published' => 13 === $i ? gmdate( 'Y-m-d H:i:s', max( intdiv( $now, 86400 ) * 86400 + 1, $now - 240 - $k * 660 ) ) : gmdate( 'Y-m-d', $now - ( 13 - $i ) * 86400 ) . ' 0' . ( $k % 6 ) . ':10:00', 'source_updated' => null, 'title' => sprintf( 'CVE-2026-9%05d', $n ), 'summary' => array( 'Test record. An issue was found that has no product in its text.', 'Example Router before 7.1 allows remote attackers to restart the device via a crafted request. Test record.', 'A vulnerability in the web console of Example Mail Server could allow an unauthenticated, remote attacker to read messages. Test record.', 'The Example Forms plugin for WordPress is vulnerable to SQL injection in all versions up to 2.3. Test record.' )[ $n % 4 ], 'assessment' => null === $score ? null : array( 'version' => '3.1', 'score' => $score, 'source' => 'nvd@nist.gov' ) + ( isset( $vectors[ (string) $score ] ) ? array( 'vector' => 'CVSS:3.1/AV:' . $vectors[ (string) $score ] ) : array() ), 'cve_ids' => array(), 'kev_confirmed' => 0 );
	}
}
foreach ( array( 'cisa-advisories', 'cert-eu', 'msrc' ) as $s => $source ) {
	for ( $k = 0; $k < 4; $k++ ) {
		$rows[] = array( 'source' => $source, 'source_id' => $source . $k, 'canonical_url' => array( 'https://www.cisa.gov/', 'https://cert.europa.eu/', 'https://msrc.microsoft.com/' )[ $s ], 'published' => gmdate( 'Y-m-d H:i:s', $now - ( 1 + $s + 2 * $k ) * 43200 ), 'source_updated' => null, 'title' => 'Test record: synthetic advisory ' . ( 4 * $s + $k + 1 ) . ' about Exchange Server', 'summary' => 'Synthetic.', 'assessment' => null, 'cve_ids' => array(), 'kev_confirmed' => 0 );
	}
}
usort( $rows, static fn( $a, $b ) => strcmp( $b['published'], $a['published'] ) ?: strcmp( $b['source_id'], $a['source_id'] ) );
$health = array_fill_keys( array( 'kev', 'nvd', 'cisa-advisories', 'cert-eu', 'msrc' ), array( 'last_success' => $now - 1800, 'last_error' => '' ) );
$model  = cdra_dashboard_model( $rows, $kev, array( 'source_health' => $health, 'origin' => null, 'checkpoint' => null, 'window' => null, 'completed' => null, 'backfill' => array( 'status' => 'not_requested' ), 'queue_total' => count( $rows ) ), $now );
$periods = array();
foreach ( array( 7, 30, 90 ) as $days ) {
	$from   = gmdate( 'Y-m-d', $now - ( $days - 1 ) * 86400 );
	$values = array( 'critical' => 0, 'nvd' => 0, 'kev' => 0, 'ransomware' => 0 );
	foreach ( $rows as $row ) {
		if ( 'nvd' === $row['source'] && $row['published'] >= $from ) { ++$values['nvd']; if ( ( $row['assessment']['score'] ?? 0 ) >= 9 ) { ++$values['critical']; } }
	}
	foreach ( $kev['vulnerabilities'] as $v ) {
		if ( $v['dateAdded'] >= $from ) { ++$values['kev']; if ( 'Known' === $v['knownRansomwareCampaignUse'] ) { ++$values['ransomware']; } }
	}
	$periods[ $days ] = array( 'start' => $from, 'end' => gmdate( 'Y-m-d', $now ), 'counts' => $values );
}
$model['_revision'] = hash( 'sha256', json_encode( $model ) );
echo json_encode( array( 'now' => $now, 'catalog' => $kev, 'rows' => $rows, 'dashboard' => $model, 'periods' => array( 'revision' => $model['_revision'], 'reference_day' => gmdate( 'Y-m-d', $now ), 'generated_at' => $now, 'periods' => $periods ) ) );
