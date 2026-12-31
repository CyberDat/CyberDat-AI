<?php
/**
 * News and the home page as the site has them: articles that came out the way the owner publishes them, without a format, some with the logo of
 * a company on their cover, AI News among them, drafts that wait, and older SAMPLE DATA with the mark Featured Story. Texts are synthetic, names and
 * logos of the companies are real. Instead of seed.php: php /repo/preview/queue/seed-news-logos.php in the web container.
 * SHOW=11 AI=0 SKIP=2 php … only changes what is out: that many of the newest articles, with or without AI News, without the first two.
 */
if ( PHP_SAPI !== 'cli' ) { exit; }
$show = static function (): void {
	global $wpdb; $most = (int) ( getenv( 'SHOW' ) ?: 99 ); $skip = (int) getenv( 'SKIP' ); $ai = '0' !== getenv( 'AI' );
	foreach ( $wpdb->get_results( "SELECT p.ID, p.post_type FROM {$wpdb->posts} p JOIN {$wpdb->postmeta} m ON m.post_id = p.ID AND m.meta_key = '_cdca_c2_publication' ORDER BY p.post_date DESC, p.ID DESC" ) as $p ) { $out = ( $ai || 'ai_news' !== $p->post_type ) && $skip-- <= 0 && $most-- > 0; $wpdb->update( $wpdb->posts, array( 'post_status' => $out ? 'publish' : 'private' ), array( 'ID' => $p->ID ) ); }
	foreach ( get_posts( array( 'post_type' => 'post', 'post_status' => 'any', 'numberposts' => -1, 'fields' => 'ids', 'meta_key' => '_stand_story' ) ) as $id ) { $wpdb->update( $wpdb->posts, array( 'post_status' => '0' === getenv( 'SAMPLES' ) ? 'private' : 'publish' ), array( 'ID' => $id ) ); }
	delete_transient( CYBERDAT_NEWS_INDEX ); wp_cache_flush();
};
if ( getenv( 'SHOW' ) ) { $_SERVER['HTTP_HOST'] = '127.0.0.1'; require '/var/www/html/wp-load.php'; if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND ) { exit( 1 ); } $show(); exit; }

// Company and product as the sources name them, newest last. '' has no logo in the library.
$stand_names = array( array( 'Vates', 'Xen Orchestra' ), array( 'Cisco', 'Catalyst SD-WAN Manager' ), array( 'Atlassian', 'Confluence Data Center and Server' ), array( 'Grafana Labs', 'Grafana' ), array( 'Broadcom', 'VMware vCenter Server' ), array( 'argoproj', 'Argo CD' ), array( 'Fortinet', 'FortiAnalyzer' ), array( 'Liferay', 'Portal and DXP' ), array( 'GitLab', 'Community and Enterprise Edition' ), array( 'Apache', 'HTTP Server' ), array( 'PaperCut', 'MF' ) );
$stand_first = true;
$stand_drafts = static function ( $group, $pages, $read ) use ( $stand_names ): array {
	$security = static function ( int $n ) use ( $group, $pages, $stand_names ): array {
		list( $vendor, $product ) = $stand_names[ $n % count( $stand_names ) ];
		$as = static fn( $v ) => json_decode( str_replace( array( 'Xen Orchestra', 'Vates' ), array( $product, $vendor ), json_encode( $v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) ) );
		$input = $as( $group->input ); $input->evidence_sha256 = CDCA_C2_JSON::hash( $input->evidence_snapshot ); $page = $as( $pages->group->document );
		if ( 1 === $n % 4 ) { $page->headline = "A login bypass in the web console of $product lets anyone on the network read the settings of every server and the names of all administrators, vendor says"; }
		return array( "$vendor $product, stand article $n", $input, $page, 'c2-page/1' );
	};
	$ai = static function ( int $n ): array {
		list( $company, $product ) = array( array( 'Halden Labs', 'Larch 3' ), array( 'Mistral AI', 'Mistral Large' ), array( 'Google', 'Gemini' ) )[ $n % 3 ];
		$snapshot = array( 'schema' => 'cyberdat-ai-news-evidence/1', 'event' => 'stand-' . $n, 'sources' => array( array( 'id' => 'S1', 'publisher' => $company, 'title' => $product, 'url' => 'https://halden.example/blog/' . $n, 'published_at' => '2030-05-14', 'role' => 'first_party', 'supplementary' => false, 'text' => "$product answers long questions in one request." ) ) );
		$page = array( 'schema' => 'cyberdat-ai-news-document/1', 'language' => 'en', 'type' => 'model_release', 'topic' => 'models', 'headline' => "$product reads long documents in one request, stand story $n", 'dek' => 'A synthetic story of the local stand about long inputs.', 'short_version' => array( "$product takes long inputs.", 'The stand made this story up.', 'Nothing here is a real release.' ), 'what_is_new' => array( "$product takes a long document in one request." ), 'why_it_matters' => array( 'Long inputs need no splitting.' ), 'the_numbers' => array( 'The stand has no numbers.' ), 'how_to_try' => array(), 'unknowns' => array( 'The license is not named.' ), 'key_facts' => array( array( 'name' => 'Model', 'value' => $product ), array( 'name' => 'Price', 'value' => 'Not named' ) ), 'term_name' => '', 'term_text' => '', 'cover_company' => $company, 'cover_product' => $product, 'cover_line' => 'Long documents in one request', 'commands' => '', 'chart' => array(), 'chart_caption' => '', 'chart_by' => '' );
		$input = json_decode( json_encode( array( 'schema' => 'cyberdat-ai-news-input/1', 'job_id' => 1, 'revision' => 1, 'brief' => array( 'kind' => 'model_release', 'event' => 'stand-' . $n, 'subject' => $product, 'owner_words' => null ), 'evidence_snapshot' => $snapshot ) ) ); $input->evidence_sha256 = CDCA_C2_JSON::hash( $input->evidence_snapshot );
		return array( "$product, stand story $n", $input, json_decode( json_encode( $page ) ), 'ai-news/1' );
	};
	$out = array(); $next = 0; for ( $n = 0; $n < 30; $n++ ) { $out[] = 2 === $n % 3 && $n > 3 ? $ai( intdiv( $n, 3 ) ) : $security( $next++ ); }
	return array_merge( $out, array( $security( 42 ), $security( 43 ), $ai( 10 ) ) ); // the last three wait for the owner
};
$stand_logos = static function (): array { // as the owner approves a candidate out of the package
	$out = array();
	foreach ( array( 'Cisco', 'Atlassian', 'Grafana Labs', 'Broadcom', 'VMware', 'Argo', 'Fortinet', 'Liferay', 'GitLab', 'Apache', 'PaperCut', 'Mistral AI', 'Google', 'Gemini' ) as $name ) {
		$id = CDCA_Logo_Seed::id( $name ); $v = CDCA_Logo_Library::validate( array( 'id' => $id, 'display_name' => $name, 'domains' => array( $id . '.example' ), 'aliases' => 'Argo' === $name ? array( 'argoproj' ) : array() ) ); $image = CDCA_Logo_Brands::image( $v );
		if ( $image ) { cdca_logo_library()->save( $image ); $v = CDCA_Logo_Library::approve( CDCA_Logo_Library::candidate( $v, $image, $image['source_url'], 1 ), 1, true ); } $out[ $id ] = $v; printf( "logo of %s: %s\n", $name, $image ? 'yes' : 'none' );
	}
	return $out;
};
require __DIR__ . '/seed.php';
if ( ! term_exists( 'threat-intelligence', 'category' ) ) { wp_insert_term( 'Threat Intelligence', 'category', array( 'slug' => 'threat-intelligence' ) ); }
foreach ( array( 'news' => 'News', 'analysis' => 'Analysis', 'guides' => 'Guides', 'learning' => 'Learning' ) as $slug => $name ) { if ( ! term_exists( $slug, 'editorial_format' ) ) { wp_insert_term( $name, 'editorial_format', array( 'slug' => $slug ) ); } }
CDCA_Publications::install(); if ( ! CDCA_AI_Store::installed() ) { CDCA_AI_Store::install(); } $wpdb->query( 'TRUNCATE ' . ( new CDCA_Publications( $s ) )->table() ); update_option( 'cdca_publication_enabled', true, false );
foreach ( get_posts( array( 'post_type' => array( 'post', 'ai_news', 'attachment' ), 'post_status' => 'any', 'numberposts' => -1 ) ) as $p ) { wp_delete_post( $p->ID, true ); }
$start = time() - 30 * 7200; $n = 0; $s->clock = static function () use ( &$n, $start ) { return $start + $n * 7200 - 600; };
for ( $n = 1; $n <= 30; $n++ ) { $v = $wpdb->get_row( "SELECT * FROM {$s->p}versions WHERE job_id=$n", ARRAY_A ); $c = cdca_cover_service( $s )->current( $n, 1, $v['document_hash'] ); CDCA_One_Button::approve( $s, $n, (int) $s->read( $n )['revision'], 1, $v['document_hash'], $c['signature'], 0 ); CDCA_One_Button::now( $s, $n, (int) $s->read( $n )['revision'] ); }
foreach ( array( 'One', 'Two', 'Three' ) as $i => $word ) { // what stood on the home page of staging
	$id = wp_insert_post( array( 'post_title' => "SAMPLE DATA: story $word", 'post_excerpt' => 'SAMPLE DATA, no real event.', 'post_content' => '<p>SAMPLE DATA. Nothing here is a real event.</p>', 'post_status' => 'publish', 'post_date' => gmdate( 'Y-m-d H:i:s', time() - 86400 * ( 20 + $i ) ) ) );
	wp_set_object_terms( $id, 'news', 'editorial_format' ); update_post_meta( $id, '_stand_story', 1 ); update_post_meta( $id, '_cyberdat_staging_fixture', '1' ); if ( 0 === $i ) { update_post_meta( $id, cyberdat_featured_meta_key(), true ); }
}
global $wp_rewrite; $wp_rewrite->set_permalink_structure( '/%postname%/' );
foreach ( array( 'Threat Intelligence' => array( 'threat-intelligence', 'page-templates/threat-intelligence.php' ), 'Topics' => array( 'topics', '' ), 'Cybersecurity Tools' => array( 'tools', 'page-templates/tools.php' ) ) as $title => list( $slug, $template ) ) { if ( ! get_page_by_path( $slug ) ) { wp_insert_post( array( 'post_type' => 'page', 'post_title' => $title, 'post_name' => $slug, 'post_status' => 'publish', 'page_template' => $template, 'post_content' => '' ) ); } }
flush_rewrite_rules( false ); $show();
echo wp_json_encode( array_count_values( array_map( 'get_post_type', get_posts( array( 'post_type' => array( 'post', 'ai_news' ), 'fields' => 'ids', 'meta_key' => '_cdca_c2_publication', 'numberposts' => 99 ) ) ) ) ) . "\n";
