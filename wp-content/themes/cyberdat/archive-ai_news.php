<?php
/** AI News: on the first page wire, lead, top stories, release radar, stream and deep dive; later pages only the stream. */
defined( 'ABSPATH' ) || exit;
get_header();
$lead = ! is_paged() && cyberdat_ai_news_active() ? cdan_lead() : null;
cyberdat_ai_news_part( 'head' );
if ( $lead ) {
	cyberdat_ai_news_part( 'front', array( 'lead' => $lead ) );
	cyberdat_ai_news_part( 'radar' );
}
if ( have_posts() ) :
	?>
	<section class="ai-block" aria-labelledby="ai-more"><div class="cd-section-head"><h2 id="ai-more"><?php $lead ? esc_html_e( 'More stories', 'cyberdat' ) : esc_html_e( 'Stories', 'cyberdat' ); ?></h2></div>
		<?php
		cyberdat_component( 'feed', array( 'stories' => $wp_query->posts, 'eager' => ! $lead ) );
		the_posts_pagination( array( 'mid_size' => 1, 'prev_text' => __( 'Previous', 'cyberdat' ), 'next_text' => __( 'Next', 'cyberdat' ) ) );
		?>
	</section>
	<?php
elseif ( ! $lead ) :
	cyberdat_empty( __( 'No AI News yet.', 'cyberdat' ), __( 'New stories appear here as soon as an editor publishes them.', 'cyberdat' ) );
endif;
if ( $lead ) { cyberdat_ai_news_part( 'deep-dive' ); }
cyberdat_ai_news_part( 'newsletter' );
get_footer();
