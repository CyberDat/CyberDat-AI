<?php
/** One AI topic: the layout of the other sections under the head of AI News. */
defined( 'ABSPATH' ) || exit;
get_header();
cyberdat_ai_news_part( 'head' );
if ( have_posts() ) {
	cyberdat_section_stories( $wp_query->posts, ! is_paged() );
	the_posts_pagination( array( 'mid_size' => 1, 'prev_text' => __( 'Previous', 'cyberdat' ), 'next_text' => __( 'Next', 'cyberdat' ) ) );
} else {
	cyberdat_empty( __( 'No stories on this topic yet.', 'cyberdat' ) );
}
cyberdat_ai_news_part( 'newsletter' );
get_footer();
