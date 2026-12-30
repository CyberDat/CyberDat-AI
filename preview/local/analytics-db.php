<?php
/**
 * The Research tables on the local stand (wp eval-file), filled with the rows of fixture.php, so that the drill-down of
 * cyberdat-threat-analytics runs its own SQL. Safe to run again. Schema: cyberdat-research/includes/storage.php.
 */
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND ) { exit( 1 ); }
global $wpdb;
$p       = $wpdb->prefix . 'cdra_';
$charset = $wpdb->get_charset_collate();
preg_match_all( '~"CREATE TABLE \{\$p\}(items|cves|state) \((.*?)\) ENGINE~s', file_get_contents( '/plugins/cyberdat-research/includes/storage.php' ), $tables, PREG_SET_ORDER );
foreach ( $tables as list( , $name, $columns ) ) {
	$wpdb->query( "DROP TABLE IF EXISTS {$p}{$name}" );
	$wpdb->query( "CREATE TABLE {$p}{$name} ($columns) ENGINE=InnoDB $charset" );
}
$fixture = cd_local_fixture();
$known   = array_fill_keys( array_column( $fixture['catalog']['vulnerabilities'], 'cveID' ), true );
$id      = 0;
$items   = array();
$cves    = array();
foreach ( array_reverse( $fixture['rows'] ) as $row ) {
	$payload = array( 'source_id' => $row['source_id'], 'original_title' => $row['title'], 'summary' => $row['summary'], 'assessment' => $row['assessment'], 'cve_ids' => $row['cve_ids'] );
	if ( isset( $row['cisa_original'] ) ) { $payload['cisa_original'] = $row['cisa_original']; }
	$items[] = $wpdb->prepare( '(%d,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)', ++$id, $row['source'], hash( 'sha256', $row['source_id'] ), $row['source_id'], hash( 'sha256', $row['source'] . $id ), $row['canonical_url'], hash( 'sha256', (string) $id ), wp_json_encode( $payload ), $row['published'], $row['published'], $row['published'], $row['published'], '' );
	foreach ( 'nvd' === $row['source'] ? array( $row['source_id'] ) : $row['cve_ids'] as $cve ) { $cves[] = $wpdb->prepare( '(%d,%s)', $id, $cve ); }
}
foreach ( array_chunk( $items, 200 ) as $chunk ) { $wpdb->query( "INSERT INTO {$p}items (id,source,source_key,source_id,url_key,canonical_url,content_hash,payload,source_updated,published,first_seen,last_seen,reasons) VALUES " . implode( ',', $chunk ) ); }
foreach ( array_chunk( $cves, 500 ) as $chunk ) { $wpdb->query( "INSERT INTO {$p}cves (item_id,cve) VALUES " . implode( ',', $chunk ) ); }
$model = $fixture['dashboard'];
unset( $model['_revision'] );
$wpdb->insert( $p . 'state', array( 'state_key' => 'dashboard_v1', 'payload' => wp_json_encode( $model ) ) );
delete_transient( 'cdta_periods_v1' );
WP_CLI::success( $wpdb->get_var( "SELECT COUNT(*) FROM {$p}items" ) . ' Research rows. ' . $wpdb->last_error );
