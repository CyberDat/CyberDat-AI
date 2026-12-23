<?php
/** Story card. $args: story (WP_Post), heading (2|3), excerpt (bool), feature (bool: the large card of a grid). */
defined( 'ABSPATH' ) || exit;
$story = $args['story'] ?? null;
if ( ! $story instanceof WP_Post ) { return; }
$feature  = ! empty( $args['feature'] );
$tag      = 2 === ( $args['heading'] ?? 3 ) ? 'h2' : 'h3';
$category = cyberdat_editorial_category( $story->ID );
?>
<article class="cd-card<?php echo $feature ? ' cd-card--feature' : ''; ?>" data-post-id="<?php echo esc_attr( $story->ID ); ?>">
	<?php cyberdat_cover( $story, $feature ? array( 'sizes' => '(min-width: 64rem) 620px, 92vw', 'size' => 'large' ) : array() ); ?>
	<div class="cd-card__body">
		<p class="cd-badges"><?php cyberdat_badge( cyberdat_editorial_format( $story->ID ) ); if ( cyberdat_story_kev( $story ) ) { cyberdat_badge( __( 'In CISA KEV', 'cyberdat' ), 'alert' ); } ?></p>
		<<?php echo esc_html( $tag ); ?> class="cd-card__title"><a href="<?php echo esc_url( get_permalink( $story ) ); ?>"><?php echo esc_html( get_the_title( $story ) ); ?></a></<?php echo esc_html( $tag ); ?>>
		<?php if ( ! empty( $args['excerpt'] ) ) : ?><p class="cd-card__excerpt"><?php echo esc_html( wp_trim_words( wp_strip_all_tags( get_the_excerpt( $story ) ), 28 ) ); ?></p><?php endif; ?>
		<p class="cd-meta"><?php if ( $category ) : ?><span><?php echo esc_html( $category ); ?></span><?php endif; ?><time datetime="<?php echo esc_attr( get_the_date( DATE_W3C, $story ) ); ?>"><?php echo esc_html( get_the_date( 'M j, Y', $story ) ); ?></time><span><?php echo esc_html( sprintf( /* translators: %d: minutes. */ __( '%d min', 'cyberdat' ), cyberdat_reading_minutes( $story ) ) ); ?></span></p>
	</div>
</article>
