<?php
/** Test content for the local stand (wp eval-file). Safe to run again: everything it made is replaced. */
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND ) { exit( 1 ); }
require_once ABSPATH . 'wp-admin/includes/image.php';
wp_mkdir_p( WP_CONTENT_DIR . '/uploads' );
$json = shell_exec( 'php /preview/local/fixture.php' );
if ( ! json_decode( $json, true ) ) { WP_CLI::error( 'fixture.php failed: ' . substr( (string) $json, 0, 300 ) ); }
file_put_contents( WP_CONTENT_DIR . '/uploads/cd-local-fixture.json', $json );
update_option( 'cd_local_state', 'full' );

$fixture = json_decode( $json, true );
$now     = $fixture['now'];
$raw     = $fixture['catalog'];
$raw['dateReleased'] = gmdate( 'Y-m-d\\TH:i:s.000\\Z', max( strtotime( $raw['dateReleased'] ), $now - 3600 ) );
$catalog = cyberdat_kev_validate( json_encode( $raw ), $now );
if ( is_wp_error( $catalog ) ) { WP_CLI::error( $catalog->get_error_message() ); }
cyberdat_kev_store( $catalog, cyberdat_kev_sources()[0], $now, true );

foreach ( get_posts( array( 'post_type' => array( 'post', 'page', 'attachment' ), 'post_status' => 'any', 'posts_per_page' => -1, 'fields' => 'ids' ) ) as $id ) { wp_delete_post( $id, true ); }
foreach ( array( 'news' => 'News', 'analysis' => 'Analysis', 'guides' => 'Guide', 'learning' => 'Learning' ) as $slug => $name ) {
	if ( ! term_exists( $slug, 'editorial_format' ) ) { wp_insert_term( $name, 'editorial_format', array( 'slug' => $slug ) ); }
}
$category = static function ( $name ) {
	$term = term_exists( $name, 'category' ) ?: wp_insert_term( $name, 'category' );
	return (int) $term['term_id'];
};
$covers = glob( '/preview/local/covers/*.jpeg' ) ?: array();
$cover  = static function ( $post_id, $n, $alt ) use ( $covers ) {
	if ( ! isset( $covers[ $n ] ) ) { return; }
	$file = wp_upload_bits( 'test-cover-' . $post_id . '.jpg', null, file_get_contents( $covers[ $n ] ) );
	$id   = wp_insert_attachment( array( 'post_mime_type' => 'image/jpeg', 'post_title' => 'Test cover', 'post_status' => 'inherit' ), $file['file'], $post_id );
	wp_update_attachment_metadata( $id, wp_generate_attachment_metadata( $id, $file['file'] ) );
	update_post_meta( $id, '_wp_attachment_image_alt', $alt );
	set_post_thumbnail( $post_id, $id );
};
$body = static function ( $extra = '' ) {
	$p = "<!-- wp:paragraph --><p>This is a test article for the local theme preview. It shows how a normal story reads: a short opening, a few sections, a list and a table. Nothing in it is a real event.</p><!-- /wp:paragraph -->\n";
	return $extra . $p . "<!-- wp:heading --><h2 class=\"wp-block-heading\">What happened</h2><!-- /wp:heading -->\n" . str_repeat( $p, 3 )
		. "<!-- wp:heading --><h2 class=\"wp-block-heading\">What to do</h2><!-- /wp:heading -->\n<!-- wp:list --><ul class=\"wp-block-list\"><li>Check which version you run.</li><li>Install the fixed release.</li><li>Read the logs of the last weeks.</li></ul><!-- /wp:list -->\n"
		. "<!-- wp:table --><figure class=\"wp-block-table\"><table><thead><tr><th>Branch</th><th>Vulnerable</th><th>Fixed</th></tr></thead><tbody><tr><td>Example A</td><td>before 1.2</td><td>1.2</td></tr><tr><td>Example B</td><td>before 2.5</td><td>2.5</td></tr></tbody></table></figure><!-- /wp:table -->\n" . $p;
};
$kev   = '<!-- wp:paragraph --><p>The test story names CVE-2026-19868, an entry of the CISA KEV catalogue.</p><!-- /wp:paragraph -->' . "\n";
$posts = array(
	array( 'Test: a sign-in flaw in SonicWall appliances lets attackers skip the second factor', 'news', 'Vulnerabilities', 0, 'An invented test story about a real KEV entry. What happened, what it means and the three things to check tonight.', $kev ),
	array( 'Test: cloud gateway instances open to admin operations', 'news', 'Cloud', 1, 'An invented test story with a longer summary, so that the large card shows two or three lines of text under its headline.', '' ),
	array( 'Test: console flaw hands attackers the admin account', 'news', 'Virtualization', 2, 'Short test summary.', '' ),
	array( 'Test: mail servers under active scanning', 'news', 'Email', 3, 'Short test summary.', '' ),
	array( 'Test: a story without a cover image', 'news', 'Email', 9, 'Short test summary.', '' ),
	array( 'Test: a very long headline that needs several lines because real security headlines name the product, the flaw and the consequence at once', 'news', 'Network', 9, 'Short test summary.', '' ),
	array( 'Test: coding agents can be steered by a single file', 'analysis', 'AI Security', 4, 'An invented test story for the AI Security block.', '' ),
	array( 'Test: what changed for local models this month', 'analysis', 'AI Security', 9, 'Short test summary.', '' ),
	array( 'Test: hidden text in a shared document reaches the assistant', 'analysis', 'AI Security', 9, 'Short test summary.', '' ),
	array( 'Test: a model file that runs code when it is opened', 'analysis', 'AI Security', 9, 'Short test summary.', '' ),
	array( 'Test: what an agent may do without asking', 'guides', 'AI Security', 9, 'Short test summary.', '' ),
	array( 'Test: why edge devices became the favourite door', 'analysis', 'Network', 9, 'Short test summary.', '' ),
	array( 'Test: how to check whether your installer is still exposed', 'guides', 'Web', 9, 'Short test summary.', '' ),
	array( 'Test: the CVSS score in plain words', 'learning', 'Basics', 9, 'Short test summary.', '' ),
);
foreach ( array( 'Cloud', 'Email', 'Network', 'Web', 'Virtualization', 'Vulnerabilities', 'Cloud', 'Network' ) as $i => $name ) { // Older news: the section has a second page.
	$posts[] = array( 'Test: older news story number ' . ( $i + 1 ) . ' about ' . strtolower( $name ), 'news', $name, $i % 5, 'Short test summary of an older story.', '' );
}
foreach ( $posts as $i => list( $title, $format, $cat, $image, $excerpt, $lead ) ) {
	$date = gmdate( 'Y-m-d H:i:s', $now - 3600 - $i * 32400 );
	$id   = wp_insert_post( array( 'post_title' => $title, 'post_content' => $body( $lead ), 'post_excerpt' => $excerpt, 'post_status' => 'publish', 'post_date' => $date, 'post_date_gmt' => $date, 'post_category' => array( $category( $cat ) ) ) );
	wp_set_object_terms( $id, $format, 'editorial_format' );
	$cover( $id, $image, 'Test cover image' );
	if ( 0 === $i ) { update_post_meta( $id, cyberdat_featured_meta_key(), true ); }
}
if ( function_exists( 'cd_local_c2' ) ) { // Stored as the plugin stores an approved article (publication.php).
	foreach ( array( 'story' => 'c2-story', 'group' => 'c2-group' ) as $name => $slug ) {
		$data  = cd_local_c2( $name );
		$title = cdca_story_title( $data['document'], $data['snapshot'] );
		$date  = gmdate( 'Y-m-d H:i:s', $now - 324000 - ( 'group' === $name ? 3600 : 0 ) );
		$id    = wp_insert_post( wp_slash( array( 'post_title' => $title, 'post_name' => $slug, 'post_excerpt' => $title, 'post_content' => cdca_article_render( $data['document'], $data['snapshot'], array( 'id' => 'local-' . $name ) ), 'post_status' => 'publish', 'post_date' => $date, 'post_date_gmt' => $date, 'post_category' => array( $category( 'Virtualization' ) ), 'meta_input' => array( '_cdca_c2_document_schema' => $data['document']['schema'], '_cd_local_c2' => $name ) ) ) );
		wp_set_object_terms( $id, 'news', 'editorial_format' );
		$cover( $id, 'story' === $name ? 2 : 3, 'Test cover image' );
	}
}
$page = static function ( $title, $slug, $parent = 0, $template = '' ) {
	return wp_insert_post( array( 'post_type' => 'page', 'post_title' => $title, 'post_name' => $slug, 'post_parent' => $parent, 'post_status' => 'publish', 'page_template' => $template, 'post_content' => $template ? '' : '<!-- wp:paragraph --><p>Test page.</p><!-- /wp:paragraph -->' ) );
};
$page( 'Topics', 'topics' );
update_option( 'wp_page_for_privacy_policy', wp_insert_post( array( 'post_type' => 'page', 'post_title' => 'Privacy Policy', 'post_name' => 'privacy-policy', 'post_status' => 'draft', 'post_content' => '<p>Suggested text of WordPress.</p>' ) ) ); // As every new WordPress; deploy/legal-pages/pages.php makes the six pages.
$page( 'Threat Intelligence', 'threat-intelligence', 0, 'page-templates/threat-intelligence.php' );
$hub = $page( 'Cybersecurity Tools', 'tools', 0, 'page-templates/tools.php' );
foreach ( cyberdat_planned_tools() as $tool ) {
	$id = wp_insert_post( array( 'post_type' => 'page', 'post_title' => $tool['title'], 'post_name' => $tool['slug'], 'post_parent' => $hub, 'post_status' => 'draft', 'page_template' => 'page-templates/tool.php' ) );
	update_post_meta( $id, '_cyberdat_tool', array( 'reviewed' => true, 'summary' => $tool['description'], 'how_it_works' => 'Test text.', 'documentation' => 'Test text.', 'examples' => 'Test text.', 'faq' => 'Test text.' ) );
	wp_update_post( array( 'ID' => $id, 'post_status' => 'publish' ) );
}
WP_CLI::success( count( $posts ) . ' posts, ' . count( cyberdat_ready_tools() ) . ' tool pages.' );
