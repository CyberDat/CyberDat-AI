<?php
/** Local stand: wp eval-file variants.php N  leaves N news and N AI Security stories besides the lead; "all" restores. */
$n = $args[0] ?? 'all';
$posts = get_posts( array( 'post_type' => 'post', 'post_status' => array( 'publish', 'draft' ), 'posts_per_page' => -1 ) );
$seen = array( 'news' => 0, 'ai' => 0 );
foreach ( $posts as $post ) {
	if ( get_post_meta( $post->ID, cyberdat_featured_meta_key(), true ) ) { continue; }
	$keep = true;
	if ( has_term( 'ai-security', 'category', $post ) ) { $keep = 'all' === $n || ++$seen['ai'] <= (int) $n; }
	elseif ( has_term( 'news', 'editorial_format', $post ) ) { $keep = 'all' === $n || ++$seen['news'] <= (int) $n; }
	wp_update_post( array( 'ID' => $post->ID, 'post_status' => $keep ? 'publish' : 'draft' ) );
}
