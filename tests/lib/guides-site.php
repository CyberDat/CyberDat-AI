<?php
/** Helper of tests/guides.test.py: one command inside its throw-away WordPress. Arguments: site directory, command, host, more. */
declare(strict_types=1);
if ( 'cli' !== PHP_SAPI || ! is_file( $argv[1] . '/THROW-AWAY' ) ) { exit( 2 ); }
error_reporting( E_ALL & ~E_DEPRECATED );
define( 'WP_CLI', true );
final class WP_CLI {
	public static function log( $text ) { echo $text, "\n"; }
	public static function success( $text ) { echo 'Success: ', $text, "\n"; }
	public static function error( $text ) { echo 'Error: ', $text, "\n"; exit( 1 ); }
	public static function add_command( ...$x ) {}
	public static function add_hook( ...$x ) {}
}
$_SERVER += array( 'HTTP_HOST' => $argv[3], 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/' );
if ( 'install' === $argv[2] ) { define( 'WP_INSTALLING', true ); }
require $argv[1] . '/wp-load.php';
$command = $argv[2];
if ( 'install' === $command ) {
	require_once ABSPATH . 'wp-admin/includes/upgrade.php';
	wp_install( 'CyberDat', 'quorvexlogin', 'quorvex@example.invalid', true, '', bin2hex( random_bytes( 12 ) ) ); // The user every answer is searched for.
	update_option( 'template', 'cyberdat' );
	update_option( 'stylesheet', 'cyberdat' );
	update_option( 'permalink_structure', '/%postname%/' );
} elseif ( 'seed' === $command ) {
	foreach ( array( 'news' => 'News', 'analysis' => 'Analysis', 'guides' => 'Guides' ) as $slug => $name ) { wp_insert_term( $name, 'editorial_format', array( 'slug' => $slug ) ); }
	$story = static function ( $title, $slug, $format, $more = array() ) {
		$id = wp_insert_post( $more + array( 'post_title' => $title, 'post_name' => $slug, 'post_status' => 'publish', 'post_excerpt' => 'About it.', 'post_content' => '<p>He said "yes" -- and wrote WordPress.</p>', 'post_date' => '2026-12-30 10:00:00' ), true );
		if ( $format ) { wp_set_object_terms( $id, $format, 'editorial_format' ); }
		return $id;
	};
	$story( 'A story of the news', 'a-story', array( 'news' ) );
	$story( 'News with a guide in it', 'both', array( 'news', 'guides' ) );
	$story( 'An analysis', 'an-analysis', array( 'analysis' ) );
	$story( 'A post without a format', 'plain-post', array() );
	$tools = wp_insert_post( array( 'post_type' => 'page', 'post_title' => 'Tools', 'post_name' => 'tools', 'post_status' => 'publish', 'meta_input' => array( '_wp_page_template' => 'page-templates/tools.php' ) ) );
	foreach ( array( 'email-header-analyzer', 'cvss-calculator', 'lotl-command-analyzer', 'log-anonymizer' ) as $slug ) {
		// The theme publishes a tool only when its page is complete, so it starts as a draft.
		$id = wp_insert_post( array( 'post_type' => 'page', 'post_parent' => $tools, 'post_title' => $slug, 'post_name' => $slug, 'post_status' => 'draft', 'page_template' => 'page-templates/tool.php' ) );
		update_post_meta( $id, '_cyberdat_tool', array_fill_keys( array( 'summary', 'how_it_works', 'documentation', 'examples', 'faq' ), 'Text.' ) + array( 'reviewed' => true ) );
		wp_update_post( array( 'ID' => $id, 'post_status' => 'publish' ) );
	}
	$menu = wp_create_nav_menu( 'Main' );
	foreach ( array( 'News' => '/news/', 'Analysis' => '/analysis/', 'Guides' => '/guides/', 'Tools' => '/tools/' ) as $name => $path ) { wp_update_nav_menu_item( $menu, 0, array( 'menu-item-title' => $name, 'menu-item-url' => home_url( $path ), 'menu-item-status' => 'publish' ) ); }
	set_theme_mod( 'nav_menu_locations', array_fill_keys( array_keys( get_registered_nav_menus() ), $menu ) );
	flush_rewrite_rules( false );
} elseif ( 'guides' === $command ) {
	wp_set_current_user( 1 );
	$args = array_slice( $argv, 4 );
	require dirname( __DIR__, 2 ) . '/deploy/guides/guides.php';
} elseif ( 'rows' === $command ) { // The whole database but for what every request writes, and every file of the uploads.
	global $wpdb;
	$all = array();
	foreach ( $wpdb->get_col( 'SHOW TABLES' ) as $table ) { $all[ $table ] = $wpdb->get_results( "SELECT * FROM `$table`" . ( $table === $wpdb->options ? " WHERE option_name <> 'cron' AND option_name NOT LIKE '%transient%' ORDER BY option_name" : ' ORDER BY 1, 2' ), ARRAY_A ); }
	$files = array();
	foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( WP_CONTENT_DIR . '/uploads', FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST ) as $file ) { $files[ $file->getPathname() ] = $file->isFile() ? hash_file( 'sha256', $file->getPathname() ) : ''; }
	ksort( $files );
	echo json_encode( array( $all, $files ) );
} elseif ( 'php' === $command ) {
	echo json_encode( eval( $argv[4] ), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
}
