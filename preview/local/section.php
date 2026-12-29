<?php
/** Local stand: wp eval-file section.php N  shows exactly N stories in Learning and in the topic Basics; "all" restores. */
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND ) { exit( 1 ); }
$n = $args[0] ?? 'all';
foreach ( get_posts( array( 'post_type' => 'post', 'post_status' => 'any', 'posts_per_page' => -1, 'meta_key' => '_cd_local_section' ) ) as $post ) { wp_delete_post( $post->ID, true ); }
$own = get_posts( array( 'post_type' => 'post', 'post_status' => array( 'publish', 'draft' ), 'posts_per_page' => -1, 'category_name' => 'basics' ) );
foreach ( $own as $post ) { wp_update_post( array( 'ID' => $post->ID, 'post_status' => 'all' === $n ? 'publish' : 'draft' ) ); }
if ( 'all' === $n ) { return; }
$covers = get_posts( array( 'post_type' => 'attachment', 'posts_per_page' => 5, 'fields' => 'ids', 'post_status' => 'inherit' ) );
$term   = get_term_by( 'slug', 'basics', 'category' );
for ( $i = 1; $i <= (int) $n; $i++ ) {
	$date = gmdate( 'Y-m-d H:i:s', strtotime( '2026-10-01 05:00 UTC' ) - $i * 3600 );
	$id   = wp_insert_post( array( 'post_title' => 'Test: section story ' . $i, 'post_excerpt' => 'Short test summary.', 'post_content' => '<p>Test text.</p>', 'post_status' => 'publish', 'post_date' => $date, 'post_date_gmt' => $date, 'post_category' => array( $term->term_id ), 'meta_input' => array( '_cd_local_section' => 1 ) ) );
	wp_set_object_terms( $id, 'learning', 'editorial_format' );
	if ( $covers && $i % 4 ) { set_post_thumbnail( $id, $covers[ $i % count( $covers ) ] ); }
}
