<?php
/**
 * Story card. $args: story (WP_Post), heading (2|3), excerpt (words, 0 = none), eager (cover above the fold), layout:
 * '' small, 'feature' large (the first of a grid), 'wide' cover beside the text.
 */
defined( 'ABSPATH' ) || exit;
$story = $args['story'] ?? null;
if ( ! $story instanceof WP_Post ) { return; }
$layout   = in_array( $args['layout'] ?? '', array( 'feature', 'wide' ), true ) ? $args['layout'] : '';
$tag      = 2 === ( $args['heading'] ?? 3 ) ? 'h2' : 'h3';
$category = cyberdat_editorial_category( $story->ID );
$classes  = 'cd-card' . ( $layout ? ' cd-card--' . $layout : '' ) . ( has_post_thumbnail( $story ) ? '' : ' cd-card--no-cover' );
?>
<article class="<?php echo esc_attr( $classes ); ?>" data-post-id="<?php echo esc_attr( $story->ID ); ?>">
	<?php cyberdat_cover( $story, array( 'eager' => ! empty( $args['eager'] ) ) + ( $layout ? array( 'sizes' => '(min-width: 60rem) 600px, 92vw', 'size' => 'large' ) : array() ) ); ?>
	<div class="cd-card__body">
		<p class="cd-badges"><?php cyberdat_badge( cyberdat_editorial_format( $story->ID ) ); if ( cyberdat_story_kev( $story ) ) { cyberdat_badge( __( 'In CISA KEV', 'cyberdat' ), 'alert' ); } ?></p>
		<<?php echo esc_html( $tag ); ?> class="cd-card__title"><a href="<?php echo esc_url( get_permalink( $story ) ); ?>"><?php echo esc_html( get_the_title( $story ) ); ?></a></<?php echo esc_html( $tag ); ?>>
		<?php if ( ! empty( $args['excerpt'] ) ) : ?><p class="cd-card__excerpt"><?php echo esc_html( cyberdat_teaser( $story, (int) $args['excerpt'] ) ); ?></p><?php endif; ?>
		<p class="cd-meta"><?php if ( $category ) : ?><span><?php echo esc_html( $category ); ?></span><?php endif; ?><time datetime="<?php echo esc_attr( get_the_date( DATE_W3C, $story ) ); ?>"><?php echo esc_html( get_the_date( 'M j, Y', $story ) ); ?></time><span><?php echo esc_html( sprintf( /* translators: %d: minutes. */ __( '%d min', 'cyberdat' ), cyberdat_reading_minutes( $story ) ) ); ?></span></p>
	</div>
</article>
