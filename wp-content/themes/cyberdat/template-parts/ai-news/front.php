<?php
/** Lead story between the wire (short updates) and the editors' top stories. $args: lead (WP_Post). */
defined( 'ABSPATH' ) || exit;
$item  = cdan_item( $args['lead'] );
$wire  = array_values( array_filter( cdan_wire( 7 ), static function ( $p ) use ( $args ) { return $p->ID !== $args['lead']->ID; } ) );
$wire  = array_slice( $wire, 0, 6 );
$top   = cdan_top( $args['lead']->ID );
$fresh = $wire && time() - (int) get_post_time( 'U', true, $wire[0] ) < DAY_IN_SECONDS;
?>
<section class="ai-front<?php echo ( $wire ? ' has-wire' : '' ) . ( $top ? ' has-top' : '' ); ?>" aria-label="<?php esc_attr_e( 'Latest in AI', 'cyberdat' ); ?>">
	<article class="ai-lead" data-post-id="<?php echo esc_attr( $item['post']->ID ); ?>">
		<div class="ai-lead__cover"><?php cyberdat_cover( $item['post'], array( 'eager' => true, 'size' => 'large', 'sizes' => '(min-width: 64rem) 600px, 92vw' ) ); ?><p class="ai-tag"><?php echo esc_html( __( 'Top story', 'cyberdat' ) . ( $item['topic'] ? ' · ' . $item['topic']->name : '' ) ); ?></p></div>
		<h2><a href="<?php echo esc_url( get_permalink( $item['post'] ) ); ?>"><?php echo esc_html( get_the_title( $item['post'] ) ); ?></a></h2>
		<p class="ai-lead__dek"><?php echo esc_html( get_the_excerpt( $item['post'] ) ); ?></p>
		<ul class="ai-facts-line"><?php foreach ( cyberdat_ai_news_highlights( $item ) as $field => $value ) : ?><li><?php echo esc_html( $field ); ?> <b><?php echo esc_html( $value ); ?></b></li><?php endforeach; ?><li><?php echo esc_html( sprintf( /* translators: %d: minutes. */ __( '%d min', 'cyberdat' ), cyberdat_reading_minutes( $item['post'] ) ) . ' · ' . cyberdat_ai_news_sources_label( $item ) ); ?></li></ul>
	</article>
	<?php if ( $wire ) : ?>
		<section class="ai-wire" aria-labelledby="ai-wire"><h2 class="ai-label" id="ai-wire"><?php $fresh ? esc_html_e( 'Live wire', 'cyberdat' ) : esc_html_e( 'Wire', 'cyberdat' ); ?></h2>
			<ul<?php echo $fresh ? ' class="is-live"' : ''; ?>><?php foreach ( $wire as $post_item ) : ?><li><?php echo cyberdat_ai_news_time_tag( $post_item ); // Escaped there. ?><a href="<?php echo esc_url( get_permalink( $post_item ) ); ?>"><?php echo esc_html( get_the_title( $post_item ) ); ?></a></li><?php endforeach; ?></ul>
		</section>
	<?php endif; ?>
	<?php if ( $top ) : ?>
		<section class="ai-top" aria-labelledby="ai-top"><h2 class="ai-label" id="ai-top"><?php 5 === count( $top ) ? esc_html_e( 'Top 5', 'cyberdat' ) : esc_html_e( 'Top stories', 'cyberdat' ); ?></h2>
			<ol><?php foreach ( $top as $post_item ) : $terms = get_the_terms( $post_item, 'ai_topic' ); ?><li><?php if ( is_array( $terms ) ) : ?><span class="ai-top__topic"><?php echo esc_html( $terms[0]->name ); ?></span><?php endif; ?><a href="<?php echo esc_url( get_permalink( $post_item ) ); ?>"><?php echo esc_html( get_the_title( $post_item ) ); ?></a></li><?php endforeach; ?></ol>
		</section>
	<?php endif; ?>
</section>
