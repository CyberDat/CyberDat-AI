<?php
/**
 * Synthetic AI News for tests of the blocks that need more data than the five prototype stories have (wp eval-file):
 * "full" adds fifteen fresh "Test:" stories, five places, a deep dive, a review and a newsletter address; "clean" removes them.
 */
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND || ! function_exists( 'cdan_item' ) ) { exit( 1 ); }
foreach ( get_posts( array( 'post_type' => 'ai_news', 'post_status' => 'any', 'posts_per_page' => -1, 'meta_key' => '_cd_local_state' ) ) as $post ) { wp_delete_post( $post->ID, true ); }
delete_option( 'cd_local_newsletter' );
if ( 'full' !== ( $args[0] ?? '' ) ) { return; }
$admin = (int) get_users( array( 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ) )[0];
wp_set_current_user( $admin );
update_option( 'cd_local_newsletter', 'https://example.com/subscribe' );
$covers = get_posts( array( 'post_type' => 'attachment', 'posts_per_page' => 5, 'fields' => 'ids', 'post_status' => 'inherit', 'post_mime_type' => 'image/webp' ) );
$types  = array( 'model_release' => 'models', 'hardware' => 'hardware', 'pricing' => 'pricing' );
for ( $i = 1; $i <= 15; $i++ ) {
	$type = array_keys( $types )[ $i % 3 ];
	$date = gmdate( 'Y-m-d H:i:s', time() - $i * 1500 );
	$id   = wp_insert_post( array( 'post_type' => 'ai_news', 'post_status' => 'draft', 'post_title' => 'Test: synthetic story ' . $i . ' about ' . $types[ $type ], 'post_excerpt' => 'Synthetic text for the layout test, no real event.', 'post_date' => $date, 'post_date_gmt' => $date, 'meta_input' => array( '_cd_local_state' => 1 ) ) );
	cdan_save_document( $id, array(
		'type' => $type, 'format' => $i % 2 ? 'card' : 'article', 'short_version' => array( 'First line.', 'Second line.', 'Third line.' ),
		'sections' => $i % 2 ? array() : array( 'what_is_new' => array( 'Synthetic paragraph.' ), 'why_it_matters' => array( 'Synthetic paragraph.' ), 'unknowns' => array( 'Synthetic paragraph.' ) ),
		'key_facts' => array( 'Model' => 'Test-' . $i, 'Maker' => 'Test lab', 'Context' => $i % 6 ? '' : '256K', 'Runs locally' => $i % 2 ? 'No, API only' : 'Yes, on a test card', 'Released' => gmdate( 'Y-m-d', time() - $i * 86400 ), 'Product' => 'Test product ' . $i ),
		'numbers' => 2 === $i ? array( 'caption' => 'Synthetic speed', 'by' => 'test data', 'rows' => array( array( 'label' => 'Small', 'value' => '142', 'amount' => 142 ), array( 'label' => 'Middle', 'value' => '61', 'amount' => 61 ), array( 'label' => 'Large', 'value' => '9', 'amount' => 9 ) ) ) : array(),
		'commands' => 2 === $i ? "# synthetic\n$ runtime run test-2" : '',
		'sources' => array( array( 'title' => 'Synthetic source', 'publisher' => 'Test', 'url' => 'https://example.com/' . $i ) ),
	) );
	cdan_save_placement( $id, array( 'rank' => $i <= 5 ? $i : 0, 'deep_dive' => 2 === $i ) );
	wp_set_object_terms( $id, $types[ $type ], 'ai_topic' );
	if ( $covers && $i % 4 ) { set_post_thumbnail( $id, $covers[ $i % count( $covers ) ] ); }
	wp_update_post( array( 'ID' => $id, 'post_name' => 'test-story-' . $i, 'post_status' => 'publish', 'post_date' => $date, 'post_date_gmt' => $date, 'edit_date' => true ) );
	if ( 2 === $i ) { cdan_mark_reviewed( $id, $admin ); }
}
