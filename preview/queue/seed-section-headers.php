<?php
/**
 * Everything the heads of the sections show: the stories of seed-news-logos.php, one with an entry of the KEV catalogue, one attack investigation, the
 * pages of all tools and the threat map with the answer of tests/fixtures/threat-map. Texts, the catalogue and its CVE are synthetic.
 * Instead of seed.php: php /repo/preview/queue/seed-section-headers.php in the web container. Afterwards, to change only what is out:
 * STORIES=13 KEV=0 INVESTIGATION=0 AI=0 RADAR=old|none TITLE='<b>"quotes" & more' php … (everything not named is as at the start).
 */
if ( PHP_SAPI !== 'cli' ) { exit; }
$stand_extra = static function (): void {
	global $wpdb; $on = static fn( $name ) => '0' !== getenv( $name ); $most = false === getenv( 'STORIES' ) ? 99 : (int) getenv( 'STORIES' );
	foreach ( array( 'post', 'ai_news' ) as $type ) { foreach ( get_posts( array( 'post_type' => $type, 'post_status' => 'any', 'numberposts' => -1, 'fields' => 'ids', 'meta_key' => '_stand_extra' ) ) as $id ) { wp_delete_post( $id, true ); } }
	$add = static function ( $title, $html, $age ) { $at = gmdate( 'Y-m-d H:i:s', time() - $age ); $id = wp_insert_post( wp_slash( array( 'post_title' => $title, 'post_excerpt' => 'A synthetic story of the local stand.', 'post_content' => $html, 'post_status' => 'publish', 'post_date' => $at, 'post_date_gmt' => $at ) ) ); update_post_meta( $id, '_stand_extra', 1 ); wp_set_object_terms( $id, 'news', 'editorial_format' ); };
	if ( $on( 'KEV' ) ) { $add( 'Attackers use a flaw in Halden Gate to run commands without a login', '<p>The synthetic entry CVE-2030-20127 is in the catalogue of the stand.</p>', 4000 ); }
	if ( $on( 'INVESTIGATION' ) ) { $add( 'How one stolen token opened forty build servers of Halden Labs', '<span class="cdca-article-badge">Attack investigation</span><p>Synthetic text.</p>', 9000 ); }
	if ( false !== getenv( 'TITLE' ) ) { $add( (string) getenv( 'TITLE' ), '<p>Synthetic text.</p>', 60 ); }
	$rows = $wpdb->get_results( "SELECT p.ID, p.post_type FROM {$wpdb->posts} p JOIN {$wpdb->postmeta} m ON m.post_id = p.ID AND m.meta_key IN ( '_cdca_c2_publication', '_stand_extra', '_stand_story' ) GROUP BY p.ID ORDER BY p.post_date DESC, p.ID DESC" );
	foreach ( $rows as $p ) { $out = ( $on( 'AI' ) || 'ai_news' !== $p->post_type ) && $most-- > 0; $wpdb->update( $wpdb->posts, array( 'post_status' => $out ? 'publish' : 'private' ), array( 'ID' => $p->ID ) ); }
	delete_transient( CYBERDAT_NEWS_INDEX ); wp_cache_flush();

	define( 'CYBERDAT_CLOUDFLARE_RADAR_TOKEN', 'stand' ); // no request is made with it
	$store = new CDTM_Wpdb_Store(); if ( ! $store->installed() ) { $store->install(); } $state = getenv( 'RADAR' );
	$store->meta_delete( 'state:radar' ); $store->meta_delete( 'snapshot' );
	if ( 'none' !== $state ) { CDTM::sync_layer( $store, static fn( $url, $headers = array() ) => array( 'code' => 200, 'headers' => array(), 'body' => (string) file_get_contents( '/repo/tests/fixtures/threat-map/radar-l7-target-7d.json' ) ), 'radar', time() - ( 'old' === $state ? 5 * 86400 : 600 ), true ); }
	foreach ( $store->meta_get( 'snapshot' ) ? CDTM_View::model( CDTM::snapshot( $store ), time() )['layers'] : array() as $layer ) { if ( 'radar' === $layer['id'] ) { echo 'radar: ' . $layer['status'] . "\n"; } }
};
if ( getenv( 'CHANGE' ) ) { $_SERVER['HTTP_HOST'] = '127.0.0.1'; require '/var/www/html/wp-load.php'; if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND ) { exit( 1 ); } $stand_extra(); exit; }

require __DIR__ . '/seed-news-logos.php';
$hub = get_page_by_path( 'tools' )->ID;
foreach ( cyberdat_planned_tools() as $tool ) {
	$id = wp_insert_post( array( 'post_type' => 'page', 'post_title' => $tool['title'], 'post_name' => $tool['slug'], 'post_parent' => $hub, 'post_status' => 'draft', 'page_template' => 'page-templates/tool.php' ) );
	update_post_meta( $id, '_cyberdat_tool', array( 'reviewed' => true, 'summary' => $tool['description'], 'how_it_works' => 'Test text.', 'documentation' => 'Test text.', 'examples' => 'Test text.', 'faq' => 'Test text.' ) );
	wp_update_post( array( 'ID' => $id, 'post_status' => 'publish' ) );
}
update_option( 'cyberdat_kev_last_good', array( 'schema' => 1, 'catalog' => array( 'catalogVersion' => '2030.05.14', 'dateReleased' => gmdate( 'Y-m-d\TH:i:s.000\Z' ), 'count' => 1, 'vulnerabilities' => array( array( 'cveID' => 'CVE-2030-20127', 'vendorProject' => 'Halden', 'product' => 'Gate', 'vulnerabilityName' => 'Halden Gate flaw', 'dateAdded' => gmdate( 'Y-m-d' ), 'shortDescription' => 'Synthetic.', 'requiredAction' => 'Update.', 'dueDate' => gmdate( 'Y-m-d' ), 'knownRansomwareCampaignUse' => 'Unknown', 'notes' => '' ) ) ), 'source' => cyberdat_kev_sources()[0], 'fetched_at' => time(), 'snapshot' => false ), false );
$stand_extra();
echo count( cyberdat_available_tools() ) . " tools\n";
