<?php
/** Local stand only: preview taxonomies, no mail, and the Research projection of fixture.php. */
defined( 'ABSPATH' ) || exit;
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND || 'local' !== wp_get_environment_type() ) { return; }
require_once '/preview/demo-support.php';
function cd_local_fixture() {
	static $data = null;
	return $data ??= json_decode( (string) @file_get_contents( WP_CONTENT_DIR . '/uploads/cd-local-fixture.json' ), true );
}
function cyberdat_research_dashboard() { return 'empty' === get_option( 'cd_local_state' ) ? null : ( cd_local_fixture()['dashboard'] ?? null ); }
function cdta_periods( $d = null ) { return $d ? cd_local_fixture()['periods'] : null; }
function cdra_sources() {
	$names = array( 'kev' => 'CISA KEV', 'nvd' => 'NIST NVD', 'cisa-advisories' => 'CISA Cybersecurity Advisories', 'cert-eu' => 'CERT-EU Security Advisories', 'msrc' => 'Microsoft Security Response Center' );
	return array_map( static function ( $name ) { return array( 'name' => $name, 'fresh' => 28800, 'hosts' => array() ); }, $names );
}
// Installed on staging, not in this repository.
function cdra_source_response_at( $d, $source ) { return (int) ( $d['source_health'][ $source ]['last_success'] ?? 0 ); }
function cdra_coverage_label( $d, $source ) { return ''; }
function cdra_nvd_freshness_status( $d, $now ) { return 'Stale'; }
// From cyberdat-research/includes/analytics.php, whose other functions are staging-only.
function cdra_dashboard_filters($input){
 $choices=['ti_source'=>array_merge(['all'],array_keys(cdra_sources())),'ti_severity'=>['all','Critical','High','Medium','Low','None','Unrated'],'ti_kind'=>['all','cve','kev','advisory']];$out=[];
 foreach($choices as $key=>$allowed){$value=$input[$key]??'all';$out[$key]=is_string($value)&&in_array($value,$allowed,true)?$value:'all';}return $out;
}
function cdra_dashboard_feed($model,$filters){return array_values(array_filter($model['feed'],static fn($row)=>($filters['ti_source']==='all'||$row['source']===$filters['ti_source'])&&($filters['ti_severity']==='all'||$row['severity']===$filters['ti_severity'])&&($filters['ti_kind']==='all'||$row['kind']===$filters['ti_kind'])));}

function cdra_nvd_catchup_label( $d ) { return 'Not available'; }

/** As on staging, the theme then reads KEV through the plugin. Status follows cd_local_state (full, stale, empty). */
function cyberdat_research_active() { return true; }
function cyberdat_research_kev_view( $now = null ) {
	$state = get_option( 'cd_local_state' );
	$cache = 'empty' === $state ? null : get_option( 'cyberdat_kev_last_good' );
	return array( 'status' => 'stale' === $state ? 'Stale' : ( $cache ? 'Fresh' : 'Sync Error' ), 'cache' => $cache ?: null, 'metrics' => $cache ? cyberdat_kev_metrics( $cache['catalog'], $cache['fetched_at'] ) : null, 'reference' => $cache['fetched_at'] ?? time() );
}
function cyberdat_research_nvd_view( $id, $now = null ) { return null; }
