<?php
/** Local stand only: preview taxonomies, no mail, and the Research projection of fixture.php. */
defined( 'ABSPATH' ) || exit;
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND || 'local' !== wp_get_environment_type() ) { return; }
require_once '/preview/demo-support.php';
function cd_local_fixture() {
	static $data = null;
	return $data ??= json_decode( (string) @file_get_contents( WP_CONTENT_DIR . '/uploads/cd-local-fixture.json' ), true );
}
/** The projection from the tables of analytics-db.php, read as the Research plugin reads it. */
function cyberdat_research_dashboard() {
	global $wpdb;
	if ( 'empty' === get_option( 'cd_local_state' ) ) { return null; }
	$text = $wpdb->get_var( "SELECT payload FROM {$wpdb->prefix}cdra_state WHERE state_key = 'dashboard_v1'" );
	$data = $text ? json_decode( $text, true ) : null;
	return $data ? $data + array( '_revision' => hash( 'sha256', $text ) ) : null;
}
function cdra_sources() {
	$names = array( 'kev' => array( 'CISA KEV', 'www.cisa.gov' ), 'nvd' => array( 'NIST NVD', 'nvd.nist.gov' ), 'cisa-advisories' => array( 'CISA Cybersecurity Advisories', 'www.cisa.gov' ), 'cert-eu' => array( 'CERT-EU Security Advisories', 'cert.europa.eu' ), 'msrc' => array( 'Microsoft Security Response Center', 'msrc.microsoft.com' ) );
	return array_map( static function ( $row ) { return array( 'name' => $row[0], 'fresh' => 28800, 'hosts' => array( $row[1] ) ); }, $names );
}
/** The drill-down plugin itself; only its check for the staging server is answered for this stand, and the login of the web server is named. */
$_SERVER['REMOTE_USER'] = 'local';
$cd_analytics = file_get_contents( '/plugins/cyberdat-threat-analytics/cyberdat-threat-analytics.php' );
$cd_analytics = preg_replace( '~function cdta_staging\(\)\{.*?\}\n~s', "function cdta_staging(){return true;}\n", str_replace( array( "\r\n", '__DIR__' ), array( "\n", "'/plugins/cyberdat-threat-analytics'" ), $cd_analytics ), 1, $cd_found );
if ( 1 === $cd_found ) { eval( substr( $cd_analytics, 5 ) ); }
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

/** The state of the stand is no data of the site: the kept search index would not notice it. */
add_action( 'update_option_cd_local_state', static function () { delete_option( 'cyberdat_exposure_index' ); } );
add_action( 'add_option_cd_local_state', static function () { delete_option( 'cyberdat_exposure_index' ); } );

/** As on staging, the theme then reads KEV through the plugin. Status follows cd_local_state (full, stale, empty). */
function cyberdat_research_active() { return true; }
function cyberdat_research_kev_view( $now = null ) {
	$state = get_option( 'cd_local_state' );
	$cache = 'empty' === $state ? null : get_option( 'cyberdat_kev_last_good' );
	return array( 'status' => 'stale' === $state ? 'Stale' : ( $cache ? 'Fresh' : 'Sync Error' ), 'cache' => $cache ?: null, 'metrics' => $cache ? cyberdat_kev_metrics( $cache['catalog'], $cache['fetched_at'] ) : null, 'reference' => $cache['fetched_at'] ?? time() );
}
function cyberdat_research_nvd_view( $id, $now = null ) { return null; }

/**
 * C2 articles as on staging: the renderer and the theme module come from the content plugin's own files (fetch-c2.sh);
 * only the queue behind cdca_preview_article_data() is replaced, by the public synthetic examples of the contract.
 */
function cd_local_c2( $name ) {
	$known = array( 'story' => 'v2.4/example.story.json', 'group' => 'v2.5/example.group.json' );
	if ( ! isset( $known[ $name ] ) ) { // c2/drafts/NAME.json (not in git): {"document", "snapshot"} of a draft of this PC, seed-drafts.php makes its page
		$file = '/preview/local/c2/drafts/' . sanitize_key( $name ) . '.json';
		return is_file( $file ) ? json_decode( file_get_contents( $file ), true ) : null;
	}
	$file = '/preview/local/c2/schemas/content-agent-c2/' . $known[ $name ];
	$data = is_file( $file ) ? json_decode( file_get_contents( $file ), true ) : null;
	if ( ! $data ) { return null; }
	$out = array( 'document' => $data['result']['document'], 'snapshot' => $data['input']['evidence_snapshot'] );
	// The example leaves the score empty although its synthetic source S3 states it ("The score is 9.8."): shown in one article.
	if ( 'story' === $name ) { $out['snapshot']['story_support']['facts']['cvss'] = '9.8'; }
	return $out;
}
if ( is_dir( '/preview/local/c2/wp-content' ) ) {
	$cd_c2 = '/preview/local/c2/wp-content/plugins/cyberdat-content/includes/';
	foreach ( array( 'c2/error.php', 'c2/unicode.php', 'article-render.php' ) as $cd_file ) { require_once $cd_c2 . $cd_file; }
	// The same line as in the plugin.
	add_action( 'after_setup_theme', static function () { $module = get_theme_file_path( '/inc/article-v3.php' ); if ( is_file( $module ) ) { require_once $module; } } );
	function cdca_preview_article_data( $id ) {
		$name = get_post_meta( $id, '_cd_local_c2', true );
		$data = $name ? cd_local_c2( $name ) : null;
		return $data ? $data + array( 'id' => 'local-' . $name, 'editor_approved' => isset( $_GET['approved'] ), 'hero' => array( 'url' => '/wp-admin/admin-ajax.php?action=cd_local_hero&post=' . (int) $id, 'alt' => 'AI-generated illustration' ) ) : null;
	}
	// The renderer accepts an HTTPS image or the private image endpoint; this is the local endpoint.
	$cd_hero = static function () {
		$file = get_attached_file( get_post_thumbnail_id( (int) ( $_GET['post'] ?? 0 ) ) );
		$own  = '/preview/local/c2/drafts/' . sanitize_key( (string) get_post_meta( (int) ( $_GET['post'] ?? 0 ), '_cd_local_c2', true ) ) . '.webp'; // the cover made for this draft
		if ( is_file( $own ) ) { $file = $own; }
		if ( ! $file ) { status_header( 404 ); exit; }
		header( 'Content-Type: ' . ( str_ends_with( $file, '.webp' ) ? 'image/webp' : 'image/jpeg' ) );
		readfile( $file );
		exit;
	};
	add_action( 'wp_ajax_nopriv_cd_local_hero', $cd_hero );
	add_action( 'wp_ajax_cd_local_hero', $cd_hero );
}

