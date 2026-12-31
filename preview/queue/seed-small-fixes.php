<?php
/**
 * The site around the queue: two articles published the way the owner does it, two more drafts whose pictures wait without a choice (for
 * wp cyberdat-content first-backgrounds), sample stories in the three quiet sections, and both menus. Everything synthetic.
 * Instead of seed.php: php /repo/preview/queue/seed-small-fixes.php in the web container. OPEN=analysis (or more, with commas) gives a section three real stories.
 */
if ( PHP_SAPI !== 'cli' ) { exit; }
if ( ! getenv( 'OPEN' ) ) {
	require __DIR__ . '/seed-one-button.php';
	foreach ( array( 1, 2 ) as $id ) {
		$v = $wpdb->get_row( "SELECT * FROM {$s->p}versions WHERE job_id=$id", ARRAY_A ); $c = cdca_cover_service( $s )->current( $id, 1, $v['document_hash'] );
		CDCA_One_Button::approve( $s, $id, (int) $s->read( $id )['revision'], 1, $v['document_hash'], $c['signature'], 0 ); CDCA_One_Button::now( $s, $id, (int) $s->read( $id )['revision'] );
	}
	foreach ( array( 3, 4 ) as $id ) { foreach ( array( "illustrations/selected-$id.json", "covers/cover-$id.json" ) as $f ) { $f = '/var/lib/cyberdat-staging/content-c2/' . $f; if ( is_file( $f ) ) { unlink( $f ); } } } // as before the first picture was set by itself
} else { $_SERVER['HTTP_HOST'] = '127.0.0.1'; require '/var/www/html/wp-load.php'; if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND ) { exit( 1 ); } }
global $wp_rewrite; $wp_rewrite->set_permalink_structure( '/%postname%/' );
foreach ( get_posts( array( 'post_type' => 'post', 'post_status' => 'any', 'numberposts' => -1, 'meta_key' => '_stand_story' ) ) as $p ) { wp_delete_post( $p->ID, true ); }
if ( $hello = get_page_by_path( 'hello-world', OBJECT, 'post' ) ) { wp_delete_post( $hello->ID, true ); }
$sections = array( 'news' => 'News', 'analysis' => 'Analysis', 'guides' => 'Guides', 'learning' => 'Learning' );
foreach ( $sections as $slug => $name ) { if ( ! term_exists( $slug, 'editorial_format' ) ) { wp_insert_term( $name, 'editorial_format', array( 'slug' => $slug ) ); } }
$add = static function ( string $slug, int $n, bool $sample ) use ( $sections ) {
	$id = wp_insert_post( array( 'post_title' => ( $sample ? 'SAMPLE DATA: ' : 'What to check first, part ' . $n . ': ' ) . $sections[ $slug ] . ' of the stand', 'post_excerpt' => 'Short text of a stand story.', 'post_content' => '<p>Nothing here is a real event.</p>', 'post_status' => 'publish', 'post_date' => gmdate( 'Y-m-d H:i:s', time() - 86400 * $n ) ) );
	wp_set_object_terms( $id, $slug, 'editorial_format' ); update_post_meta( $id, '_stand_story', 1 ); if ( $sample ) { update_post_meta( $id, '_cyberdat_staging_fixture', '1' ); }
};
foreach ( array( 'analysis' => 4, 'guides' => 3, 'learning' => 2 ) as $slug => $many ) { for ( $n = 1; $n <= $many; $n++ ) { $add( $slug, $n, true ); } }
foreach ( array_filter( explode( ',', (string) getenv( 'OPEN' ) ) ) as $slug ) { if ( isset( $sections[ $slug ] ) ) { for ( $n = 1; $n <= 3; $n++ ) { $add( $slug, $n, false ); } } }
$page = static function ( string $title, string $slug, string $template = '', int $parent = 0 ) {
	$have = get_page_by_path( $parent ? get_post( $parent )->post_name . '/' . $slug : $slug );
	return $have ? $have->ID : wp_insert_post( array( 'post_type' => 'page', 'post_title' => $title, 'post_name' => $slug, 'post_parent' => $parent, 'post_status' => 'publish', 'page_template' => $template, 'post_content' => '' ) );
};
$page( 'Threat Intelligence', 'threat-intelligence', 'page-templates/threat-intelligence.php' ); $hub = $page( 'Cybersecurity Tools', 'tools', 'page-templates/tools.php' ); $tool = cyberdat_planned_tools()[0];
$tool_page = $page( $tool['title'], $tool['slug'], 'page-templates/tool.php', $hub ); update_post_meta( $tool_page, '_cyberdat_tool', array( 'reviewed' => true, 'summary' => $tool['description'], 'how_it_works' => 'Test text.', 'documentation' => 'Test text.', 'examples' => 'Test text.', 'faq' => 'Test text.' ) );
$places = array();
foreach ( array( 'primary' => array( 'news', 'analysis', 'guides', 'learning' ), 'footer' => array( 'news', 'analysis', 'guides', 'learning', 'topics' ) ) as $place => $entries ) {
	$old = wp_get_nav_menu_object( "Stand $place" ); if ( $old ) { wp_delete_nav_menu( $old->term_id ); } $menu = wp_create_nav_menu( "Stand $place" ); $places[ $place ] = $menu;
	wp_update_nav_menu_item( $menu, 0, array( 'menu-item-title' => 'Home', 'menu-item-url' => home_url( '/' ), 'menu-item-status' => 'publish' ) );
	foreach ( $entries as $slug ) { // the main menu names the section, the footer only its address: both ways are in use
		$term = 'primary' === $place ? get_term_by( 'slug', $slug, 'editorial_format' ) : null;
		wp_update_nav_menu_item( $menu, 0, $term ? array( 'menu-item-title' => $term->name, 'menu-item-object' => 'editorial_format', 'menu-item-object-id' => $term->term_id, 'menu-item-type' => 'taxonomy', 'menu-item-status' => 'publish' ) : array( 'menu-item-title' => ucfirst( $slug ), 'menu-item-url' => home_url( "/$slug/" ), 'menu-item-status' => 'publish' ) );
	}
}
set_theme_mod( 'nav_menu_locations', $places ); flush_rewrite_rules( false );
echo wp_json_encode( array( 'open' => array_filter( array_keys( $sections ), 'cyberdat_section_open' ), 'published' => array_map( 'get_permalink', get_posts( array( 'post_type' => array( 'post', 'ai_news' ), 'fields' => 'ids', 'meta_key' => '_cdca_c2_publication', 'numberposts' => 9 ) ) ) ), JSON_UNESCAPED_SLASHES ) . "\n";
