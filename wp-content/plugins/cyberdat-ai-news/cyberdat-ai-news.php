<?php
/**
 * Plugin Name: CyberDat AI News
 * Description: Post type, topics and fields of AI News (docs/ai-news/PROPOSAL.md). Stores and checks what an editor enters; it fetches nothing, generates nothing and never publishes on its own.
 * Version: 1.0.0
 * Requires at least: 6.4
 * Requires PHP: 8.0
 */
defined( 'ABSPATH' ) || exit;

require_once __DIR__ . '/includes/document.php';
require_once __DIR__ . '/includes/items.php';
if ( is_admin() ) { require_once __DIR__ . '/includes/admin.php'; }

function cdan_register() {
	// The taxonomy goes first in the rewrite rules, so /ai-news/topic/models/ is never read as an attachment of a story.
	register_taxonomy( 'ai_topic', 'ai_news', array(
		'labels'            => array( 'name' => 'AI topics', 'singular_name' => 'AI topic' ),
		'public'            => true,
		'hierarchical'      => false,
		'show_admin_column' => true,
		'show_in_rest'      => false,
		'meta_box_cb'       => false, // One topic per story, chosen in the form.
		'rewrite'           => array( 'slug' => 'ai-news/topic', 'with_front' => false ),
	) );
	register_post_type( 'ai_news', array(
		'labels'       => array( 'name' => 'AI News', 'singular_name' => 'AI News story', 'add_new_item' => 'Add AI News story', 'edit_item' => 'Edit AI News story', 'search_items' => 'Search AI News' ),
		'public'       => true,
		'has_archive'  => 'ai-news',
		'rewrite'      => array( 'slug' => 'ai-news', 'with_front' => false ),
		'menu_icon'    => 'dashicons-superhero',
		'supports'     => array( 'title', 'excerpt', 'thumbnail', 'author', 'revisions' ),
		'show_in_rest' => false, // The fields are edited in one form and checked together; there is no REST way around it.
		'taxonomies'   => array( 'ai_topic' ),
	) );
}
add_action( 'init', 'cdan_register' );

function cdan_topics() {
	return array(
		'models' => 'Models', 'agents' => 'Agents', 'ai-coding' => 'AI Coding', 'local-ai' => 'Local AI', 'open-source' => 'Open Source', 'ai-security' => 'AI Security',
		'research' => 'Research', 'hardware' => 'Hardware', 'generative-media' => 'Generative Media', 'robotics' => 'Robotics', 'business' => 'Business',
		'regulation' => 'Regulation', 'benchmarks' => 'Benchmarks', 'pricing' => 'Pricing',
	);
}

register_activation_hook( __FILE__, static function () {
	cdan_register();
	foreach ( cdan_topics() as $slug => $name ) {
		if ( ! term_exists( $slug, 'ai_topic' ) ) { wp_insert_term( $name, 'ai_topic', array( 'slug' => $slug ) ); }
	}
	flush_rewrite_rules();
} );
// Stories and topics stay in the database: switching the plugin off and on loses nothing.
register_deactivation_hook( __FILE__, static function () {
	unregister_post_type( 'ai_news' );
	unregister_taxonomy( 'ai_topic' );
	flush_rewrite_rules();
} );
