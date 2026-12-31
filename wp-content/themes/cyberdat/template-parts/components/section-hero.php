<?php
/** Head of a section (inc/section-hero.php). $args: key, scene, title, text, facts, links, label, data, pause. */
defined( 'ABSPATH' ) || exit;
?>
<header class="sh is-<?php echo esc_attr( $args['key'] ); ?>" data-scene="<?php echo esc_attr( $args['scene'] ); ?>">
	<canvas class="sh__scene" aria-hidden="true"></canvas>
	<div class="sh__in">
		<div class="sh__text">
			<h1><?php echo esc_html( $args['title'] ); ?></h1>
			<p class="sh__say"><?php echo esc_html( $args['text'] ); ?></p>
			<div class="sh__meta">
				<?php foreach ( $args['facts'] as $fact ) : ?><span><?php echo $fact; // Escaped in cyberdat_section_hero_content(). ?></span><?php endforeach; ?>
				<?php if ( $args['pause'] ) : ?><button type="button" class="sh__pause" data-scene-pause data-label-pause="<?php esc_attr_e( 'Pause', 'cyberdat' ); ?>" data-label-play="<?php esc_attr_e( 'Play', 'cyberdat' ); ?>" data-name-pause="<?php esc_attr_e( 'Pause the picture', 'cyberdat' ); ?>" data-name-play="<?php esc_attr_e( 'Play the picture', 'cyberdat' ); ?>" hidden><?php esc_html_e( 'Pause', 'cyberdat' ); ?></button><?php endif; ?>
			</div>
			<?php if ( $args['links'] ) : ?><nav class="sh__links" aria-label="<?php echo esc_attr( $args['label'] ); ?>"><?php foreach ( $args['links'] as list( $label, $url ) ) : ?><a href="<?php echo esc_url( $url ); ?>"><?php echo esc_html( $label ); ?></a><?php endforeach; ?></nav><?php endif; ?>
		</div>
	</div>
	<script type="application/json" data-scene-data><?php echo cyberdat_scene_json( $args['data'] ); // phpcs:ignore WordPress.Security.EscapeOutput -- no <, >, &, ' or " leaves the encoder. ?></script>
</header>
