<?php
/** Helper of tests/legal-pages.test.py: one command inside its throw-away WordPress. Arguments: site directory, command, more. */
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
$_SERVER += array( 'HTTP_HOST' => $argv[3] ?? 'localhost', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/' );
if ( 'install' === $argv[2] ) { define( 'WP_INSTALLING', true ); }
require $argv[1] . '/wp-load.php';
$command = $argv[2];
if ( 'install' === $command ) {
	require_once ABSPATH . 'wp-admin/includes/upgrade.php';
	wp_install( 'CyberDat', 'quorvexlogin', 'quorvex@example.invalid', true, '', $argv[4] ); // The user every answer is searched for.
	wp_update_user( array( 'ID' => 1, 'user_nicename' => 'quorvexnice', 'display_name' => 'Quorvex Display', 'nickname' => 'Quorvexnick', 'user_url' => 'https://quorvex.example.invalid/', 'description' => 'Quorvex writes.' ) );
	wp_insert_user( array( 'user_login' => 'secondeditor', 'user_pass' => $argv[4], 'role' => 'editor' ) );
	update_option( 'template', 'cyberdat' );
	update_option( 'stylesheet', 'cyberdat' );
	update_option( 'active_plugins', array( 'cyberdat-ai-news/cyberdat-ai-news.php' ) );
	update_option( 'permalink_structure', '/%postname%/' );
	update_option( 'default_comment_status', 'open' );
} elseif ( 'seed' === $command ) {
	wp_set_current_user( 1 );
	kses_remove_filters();
	$line = static fn( $words ) => '<article id="a" class="cdca-article cdca-story" translate="no"><p class="cdca-article-review">CyberDat Editorial · ' . $words . ' · 31 Dec 2026</p><figure><img src="/x.png" alt=""><figcaption>Illustration: AI-generated</figcaption></figure><p>A flaw &#x1F680; 🚀 in a portal.</p></article>';
	$id   = wp_insert_post( array( 'post_title' => 'An approved article', 'post_name' => 'approved', 'post_status' => 'publish', 'post_content' => $line( 'Reviewed by a human editor' ) ) );
	wp_insert_post( array( 'post_title' => 'A draft look', 'post_name' => 'not-reviewed', 'post_status' => 'publish', 'post_content' => $line( 'AI-assisted draft — not reviewed' ) ) );
	wp_insert_comment( array( 'comment_post_ID' => $id, 'user_id' => 1, 'comment_author' => 'Quorvex Display', 'comment_author_email' => 'quorvex@example.invalid', 'comment_author_url' => 'https://quorvex.example.invalid/', 'comment_content' => 'An answer 🚀', 'comment_approved' => 1 ) );
	wp_insert_post( array( 'post_type' => 'page', 'post_title' => 'An ordinary page', 'post_name' => 'ordinary', 'post_status' => 'publish', 'post_content' => 'Words of the database.' ) );
	flush_rewrite_rules( false );
} elseif ( 'pages' === $command ) {
	wp_set_current_user( 1 );
	$args = array_slice( $argv, 4 );
	require dirname( __DIR__, 2 ) . '/deploy/legal-pages/pages.php';
} elseif ( 'rows' === $command ) { // Everything the page command may touch.
	global $wpdb;
	echo json_encode( array( $wpdb->get_results( "SELECT * FROM {$wpdb->posts} WHERE post_type <> 'customize_changeset' ORDER BY ID", ARRAY_A ), $wpdb->get_results( "SELECT post_id, meta_key, meta_value FROM {$wpdb->postmeta} ORDER BY post_id, meta_key", ARRAY_A ), get_option( 'wp_page_for_privacy_policy' ) ) );
} elseif ( 'data' === $command ) {
	update_option( 'cyberdat_legal', json_decode( $argv[4], true ) );
} elseif ( 'php' === $command ) {
	echo json_encode( eval( $argv[4] ), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
}
