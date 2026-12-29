<?php
/**
 * News on the local stand (wp eval-file news-states.php MODE [long|nocover]):
 *   drafts   publishes c2/drafts/e*.json (drafts of this PC, not in git) with their covers as news of the last days,
 *   N        leaves exactly N synthetic stories ("long": one very long headline, "nocover": none has a picture),
 *   all      brings the seeded stories back.
 */
if ( ! defined( 'CYBERDAT_PLAYGROUND' ) || ! CYBERDAT_PLAYGROUND ) { exit( 1 ); }
global $wpdb;
$mode = $args[0] ?? 'all';
$how  = $args[1] ?? '';
foreach ( get_posts( array( 'post_type' => 'post', 'post_status' => 'any', 'posts_per_page' => -1, 'meta_key' => '_cd_local_news', 'fields' => 'ids' ) ) as $id ) { wp_delete_post( $id, true ); }
$wpdb->query( "UPDATE {$wpdb->posts} SET post_status = 'publish' WHERE post_status = 'cd-parked'" );
if ( 'all' !== $mode ) { $wpdb->query( "UPDATE {$wpdb->posts} SET post_status = 'cd-parked' WHERE post_status = 'publish' AND post_type IN ( 'post'" . ( 'drafts' === $mode ? '' : ", 'ai_news'" ) . ' )' ); }
wp_cache_flush();
delete_transient( CYBERDAT_NEWS_INDEX );
$add = static function ( $title, $content, $excerpt, $time, $category, $cover ) {
	$term = term_exists( $category, 'category' ) ?: wp_insert_term( $category, 'category' );
	$date = gmdate( 'Y-m-d H:i:s', $time );
	$id   = wp_insert_post( wp_slash( array( 'post_title' => $title, 'post_excerpt' => $excerpt, 'post_content' => $content, 'post_status' => 'publish', 'post_date' => $date, 'post_date_gmt' => $date, 'post_category' => array( (int) $term['term_id'] ), 'meta_input' => array( '_cd_local_news' => 1 ) ) ) );
	wp_set_object_terms( $id, 'news', 'editorial_format' );
	if ( $cover ) { set_post_thumbnail( $id, $cover ); }
	return $id;
};
if ( 'drafts' === $mode ) {
	require_once ABSPATH . 'wp-admin/includes/image.php';
	$at = array( 50, 300, 700, 1300, 1600, 2300, 2900, 3700, 4700, 6000, 7400, 8800 ); // minutes ago, then a story every 14 hours
	foreach ( array_values( array_filter( array( 'e20', 'e22', 'e10', 'e06', 'e28', 'e01', 'e12', 'e21', 'e14', 'e18', 'e17', 'e24', 'e02', 'e25', 'e15', 'e30', 'e13', 'e07' ), static function ( $name ) { return is_file( "/preview/local/c2/drafts/$name.json" ); } ) ) as $n => $name ) {
		$data = cd_local_c2( $name );
		$key  = 'cd-local-cover-' . $name;
		$file = "/preview/local/c2/drafts/$name.webp";
		$old  = get_posts( array( 'post_type' => 'attachment', 'post_status' => 'inherit', 'name' => $key, 'numberposts' => 1, 'fields' => 'ids' ) );
		$cover = $old[0] ?? 0;
		if ( ! $cover && is_file( $file ) ) {
			$upload = wp_upload_bits( $key . '.webp', null, file_get_contents( $file ) );
			$cover  = wp_insert_attachment( array( 'post_mime_type' => 'image/webp', 'post_title' => $key, 'post_name' => $key, 'post_status' => 'inherit' ), $upload['file'] );
			wp_update_attachment_metadata( $cover, wp_generate_attachment_metadata( $cover, $upload['file'] ) );
		}
		$title = cdca_story_title( $data['document'], $data['snapshot'] );
		$add( $title, cdca_article_render( $data['document'], $data['snapshot'], array( 'id' => 'local-' . $name, 'reviewed' => true ) ), $title, time() - 60 * ( $at[ $n ] ?? 8800 + 840 * ( $n - 11 ) ), 'Vulnerabilities', $cover );
	}
} elseif ( 'all' !== $mode ) {
	$covers = get_posts( array( 'post_type' => 'attachment', 'post_status' => 'inherit', 'posts_per_page' => 5, 'fields' => 'ids', 'orderby' => 'ID', 'order' => 'ASC' ) );
	for ( $i = 1; $i <= (int) $mode; $i++ ) {
		$long = 'long' === $how && 1 === $i;
		$add(
			$long ? 'Test: a very long headline that names the vendor, the product, the affected component, the kind of flaw, what an attacker can do with it, who found it and what administrators should install before the weekend because the first attacks have already been seen' : 'Test: news story number ' . $i . ( $i % 2 ? ' about a mail server' : ' about a cloud gateway that needs a second line' ),
			'<p>' . ( 0 === $i % 3 ? 'The test story names CVE-2026-19868, an entry of the CISA KEV catalogue. ' : '' ) . 'Test text of a story, long enough for two lines of the summary under the headline of the big block.</p>', 'Short test summary.', time() - 3000 - $i * 30000, 'Network', 'nocover' === $how || ! $covers ? 0 : $covers[ $i % count( $covers ) ]
		);
	}
}
delete_transient( CYBERDAT_NEWS_INDEX );
WP_CLI::success( count( cyberdat_news_index() ) . ' news stories.' );
