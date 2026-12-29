<?php
/** AI News on the local stand (wp eval-file), from ai-news/stories.json. Safe to run again. No story is marked as reviewed: no editor read them. */
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND || ! function_exists( 'cdan_item' ) ) { exit( 1 ); }
require_once ABSPATH . 'wp-admin/includes/image.php';
wp_set_current_user( (int) get_users( array( 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ) )[0] ); // The plugin publishes only for a person.
foreach ( get_posts( array( 'post_type' => 'ai_news', 'post_status' => 'any', 'posts_per_page' => -1 ) ) as $post ) { wp_delete_attachment( (int) get_post_thumbnail_id( $post ), true ); wp_delete_post( $post->ID, true ); }
$dir = '/preview/local/ai-news/';
if ( ! is_file( $dir . 'stories.json' ) ) { WP_CLI::warning( 'No AI News: run fetch-ai-news.cjs first.' ); return; }
$published = 0;
foreach ( json_decode( file_get_contents( $dir . 'stories.json' ), true ) as $story ) {
	$date = gmdate( 'Y-m-d H:i:s', strtotime( $story['written'] ) ); // When the text was really finished.
	$id   = wp_insert_post( wp_slash( array( 'post_type' => 'ai_news', 'post_status' => 'draft', 'post_title' => $story['title'], 'post_name' => $story['slug'], 'post_excerpt' => $story['dek'], 'post_date' => $date, 'post_date_gmt' => $date ) ) );
	cdan_save_document( $id, $story['document'] );
	wp_set_object_terms( $id, $story['topic'], 'ai_topic' );
	$file  = wp_upload_bits( $story['cover'], null, file_get_contents( $dir . $story['cover'] ) );
	$image = wp_insert_attachment( array( 'post_mime_type' => str_ends_with( $story['cover'], '.jpg' ) ? 'image/jpeg' : 'image/webp', 'post_title' => 'AI News cover', 'post_excerpt' => 'Illustration: AI-generated', 'post_status' => 'inherit' ), $file['file'], $id );
	wp_update_attachment_metadata( $image, wp_generate_attachment_metadata( $image, $file['file'] ) );
	update_post_meta( $image, '_wp_attachment_image_alt', $story['alt'] );
	set_post_thumbnail( $id, $image );
	wp_update_post( array( 'ID' => $id, 'post_status' => 'publish', 'post_date' => $date, 'post_date_gmt' => $date, 'edit_date' => true ) );
	if ( 'publish' === get_post_status( $id ) ) { $published++; } else { WP_CLI::warning( $story['slug'] . ': ' . implode( ' ', cdan_problems( cdan_document( $id ), $story['title'], $story['dek'] ) ) ); }
}
WP_CLI::success( $published . ' AI News stories.' );
