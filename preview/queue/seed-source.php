<?php
/**
 * The source of an article changed: four drafts and three jobs of the queue, everything synthetic. Instead of seed.php:
 * php /repo/preview/queue/seed-source.php in the web container. The states of the queue come from the real cycle, without its collecting.
 */
if ( PHP_SAPI !== 'cli' ) { exit; }
$cves = static fn( int $n ) => array( 'CVE-2026-7' . $n . '101', 'CVE-2026-7' . $n . '102' ); $titles = array( 'The source got a score, versions and a date', 'A withdrawn CVE', 'Gone from CISA KEV', 'Only the priority changed', 'The queue: the server collects anew', 'The queue: nothing came of it', 'The queue: the CVE is withdrawn' );
$stand_drafts = static function ( $group, $pages ) use ( $cves, $titles ): array {
	$out = array(); foreach ( $titles as $n => $title ) {
		$with = static fn( $v ) => json_decode( str_replace( array( 'CVE-2026-12345', 'CVE-2026-12346' ), $cves( $n ), json_encode( $v ) ) );
		$input = $with( $group->input ); $audit = json_encode( array( 'stand' => $n ) ); $input->evidence_snapshot->scope->audit_sha256 = CDCA_C2_JSON::hash( (object) array( 'original_sha256' => hash( 'sha256', $audit ) ) ); $input->evidence_sha256 = CDCA_C2_JSON::hash( $input->evidence_snapshot );
		$out[] = array( $title, $input, $with( $pages->group->document ), 'c2-page/1' );
	} return $out;
};
require __DIR__ . '/seed.php';
$import = 'CDCA_C2_Auto_Import'; foreach ( $import::schemas( $s->p, $charset ) as $ddl ) { $wpdb->query( str_replace( 'CREATE TABLE ', 'CREATE TABLE IF NOT EXISTS ', $ddl ) ); }
$written = time() - 5400; $record = static function ( string $source, string $cve, array $payload, int $seen ) use ( $wpdb, $items ): int {
	$url = 'kev' === $source ? 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' . $cve : 'https://nvd.nist.gov/vuln/detail/' . $cve; $at = gmdate( 'Y-m-d H:i:s', $seen );
	$payload += array( 'source' => $source, 'source_id' => $cve, 'original_title' => $cve, 'canonical_url' => $url, 'published' => gmdate( 'c', $seen ), 'cve_ids' => array( $cve ), 'references' => array(), 'cwe' => array() ); $json = wp_json_encode( $payload );
	$wpdb->insert( $items . 'items', array( 'source' => $source, 'source_key' => hash( 'sha256', $source . $cve ), 'source_id' => $cve, 'url_key' => hash( 'sha256', $url ), 'canonical_url' => $url, 'content_hash' => hash( 'sha256', $json ), 'payload' => $json, 'source_updated' => $at, 'published' => $at, 'first_seen' => $at, 'last_seen' => $at, 'editorial_status' => 'new', 'approved_hash' => '', 'reasons' => '[]', 'kev_confirmed' => (int) ( 'kev' === $source ), 'active' => 1 ) );
	$id = (int) $wpdb->insert_id; $wpdb->insert( $items . 'cves', array( 'item_id' => $id, 'cve' => $cve ) ); return $id;
};
$due = static fn( string $day ) => array( 'original_title' => 'Xen Orchestra authentication bypass', 'summary' => 'Xen Orchestra contains an authentication bypass.', 'cisa_original' => array( 'vendorProject' => 'Vates', 'product' => 'Xen Orchestra', 'vulnerabilityName' => 'Xen Orchestra authentication bypass', 'dateAdded' => gmdate( 'Y-m-d', time() - 86400 ), 'shortDescription' => 'Xen Orchestra contains an authentication bypass.', 'dueDate' => $day ) );
$nvd = static fn( float $score, string $before ) => array( 'summary' => 'An unauthenticated attacker can sign in to Xen Orchestra as an administrator when the plugin for external accounts is enabled.', 'vuln_status' => 'Analyzed', 'cwe' => array( 'CWE-287' ), 'assessment' => array( 'version' => '3.1', 'score' => $score, 'severity' => 'Critical', 'vector' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' ),
	'nvd_applicability' => array( 'status' => 'usable', 'configurations' => array( array( 'nodes' => array( array( 'cpeMatch' => array( array( 'vulnerable' => true, 'criteria' => 'cpe:2.3:a:vates:xen_orchestra:*:*:*:*:*:*:*:*', 'versionStartIncluding' => '6.0.0', 'versionEndExcluding' => $before ) ) ) ) ) ) ) );
$config = new CDCA_C2_Config( array( 'enabled' => true, 'origin' => 'https://staging.cyberdat.eu', 'basic_user' => 'stand', 'lease_secret' => str_repeat( '0', 64 ), 'models' => json_decode( json_encode( $group->input->generation->allowed_models ), true ) ) );
$schema = CDCA_C2_Schema::group(); $queue = new CDCA_C2_Store( $config, $schema, new CDCA_C2_Facts( $schema->caps() ) ); $kev = array();
foreach ( $titles as $n => $title ) {
	$job = $s->read( $n + 1 ); foreach ( $cves( $n ) as $i => $cve ) { $kev[ $n ][ $i ] = $record( 'kev', $cve, $due( gmdate( 'Y-m-d', time() + 86400 * 14 ) ), $written - 7200 ); }
	$e = cdca_research_evidence( $kev[ $n ][0], false ); $e['subject'] = $title; $brief = cdca_brief( $e, 'news', false ); $hash = $e['source_hash'];
	$wpdb->update( $s->p . 'jobs', array( 'research_item' => $kev[ $n ][0], 'topic_id' => $e['topic_id'], 'source_hash' => $hash, 'brief' => cdca_json( $brief ) ) + ( $n > 3 ? array( 'status' => 'queued', 'updated' => time() ) : array() ), array( 'id' => $n + 1 ) );
	$private = $brief + array( 'c2_scope_audit' => array( 'original_input_json' => json_encode( array( 'stand' => $n ) ), 'manifest' => array( 'original_sha256' => hash( 'sha256', json_encode( array( 'stand' => $n ) ) ) ) ) );
	$wpdb->update( $s->p . 'c2_snapshots', array( 'source_hash' => $hash, 'brief_hash' => cdca_hash( $brief ), 'legacy_brief' => cdca_json( $private ), 'created' => $written ), array( 'job_id' => $n + 1 ) );
	$wpdb->insert( $s->p . 'c2_jobs', array( 'job_id' => $n + 1, 'snapshot_revision' => 1, 'parent_revision' => $job['revision'], 'blocked' => '' ) );
	$wpdb->insert( $s->p . 'c2_imports', array( 'job_id' => $n + 1, 'research_item' => $kev[ $n ][0], 'source_hash' => $hash, 'identity_key' => hash( 'sha256', $title ), 'assessment' => '{}', 'local_day' => gmdate( 'Y-m-d' ), 'created' => $written ) );
	if ( $n > 3 ) { $wpdb->delete( $s->p . 'versions', array( 'job_id' => $n + 1 ) ); }
}
// What NVD and CISA did while the owner slept.
$record( 'nvd', $cves( 0 )[0], $nvd( 9.8, '6.9.3' ) + array( 'references' => array( 'https://xen-orchestra.com/blog/security-advisory-stand/' ) ), time() - 900 ); $record( 'nvd', $cves( 0 )[1], $nvd( 7.5, '6.9.3' ), time() - 900 );
$raw = json_decode( $wpdb->get_var( $wpdb->prepare( "SELECT payload FROM {$items}items WHERE id=%d", $kev[0][0] ) ), true ); $raw['cisa_original']['dueDate'] = gmdate( 'Y-m-d', time() + 86400 * 3 ); $wpdb->update( $items . 'items', array( 'payload' => wp_json_encode( $raw ), 'content_hash' => hash( 'sha256', wp_json_encode( $raw ) ) ), array( 'id' => $kev[0][0] ) );
foreach ( array( 1, 6 ) as $n ) { $record( 'nvd', $cves( $n )[0], array( 'vuln_status' => 'Rejected', 'summary' => 'This CVE ID has been withdrawn.' ), time() - 900 ); }
$wpdb->update( $items . 'items', array( 'active' => 0 ), array( 'id' => $kev[2][0] ) ); $wpdb->update( $items . 'items', array( 'priority' => 12 ), array( 'id' => $kev[3][0] ) );
foreach ( array( 4, 5 ) as $n ) { $record( 'nvd', $cves( $n )[0], $nvd( 9.1, '6.9.3' ), time() - 900 ); }
echo wp_json_encode( CDCA_C2_Source_Queue::sweep( $queue ) ) . "\n";
$failed = $wpdb->get_row( "SELECT receipt_key,ack FROM {$s->p}c2_receipts WHERE operation='rewrite_ask' AND job_id=6", ARRAY_A );
$wpdb->update( $s->p . 'c2_receipts', array( 'ack' => cdca_json( array( 'state' => 'failed', 'code' => 'ARTICLE_EVIDENCE_INSUFFICIENT', 'tries' => 4 ) + json_decode( $failed['ack'], true ) ) ), array( 'receipt_key' => $failed['receipt_key'] ) );
