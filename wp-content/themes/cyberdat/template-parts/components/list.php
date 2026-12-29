<?php
/** Compact list of stories. $args: stories (WP_Post[]), empty (text), row (bool: side by side where there is room). */
defined( 'ABSPATH' ) || exit;
$stories = $args['stories'] ?? array();
if ( ! $stories ) { cyberdat_empty( $args['empty'] ?? __( 'Nothing published here yet.', 'cyberdat' ) ); return; }
?>
<ul class="cd-list<?php echo empty( $args['row'] ) ? '' : ' cd-list--row'; ?>">
	<?php foreach ( $stories as $story ) : ?>
		<li><a href="<?php echo esc_url( get_permalink( $story ) ); ?>"><?php echo esc_html( get_the_title( $story ) ); ?></a><span class="cd-meta"><time datetime="<?php echo esc_attr( get_the_date( DATE_W3C, $story ) ); ?>"><?php echo esc_html( get_the_date( 'M j', $story ) ); ?></time><span><?php echo esc_html( sprintf( /* translators: %d: minutes. */ __( '%d min', 'cyberdat' ), cyberdat_reading_minutes( $story ) ) ); ?></span></span></li>
	<?php endforeach; ?>
</ul>
