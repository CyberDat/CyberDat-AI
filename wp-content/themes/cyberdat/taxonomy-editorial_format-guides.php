<?php
/** /guides/: the head with the trail, then a card for each published guide in the order of guides.json (inc/guides.php). */
defined( 'ABSPATH' ) || exit;
$guides = cyberdat_guides();
get_header();
cyberdat_section_hero();
if ( $guides ) :
	?>
	<div class="gl">
		<?php
		foreach ( $guides as $i => $guide ) :
			$entry   = cyberdat_guide_entry( $guide );
			$picture = cyberdat_guide_picture_data( $entry['hero'] ?? '' );
			?>
			<article class="gc"><a href="<?php echo esc_url( get_permalink( $guide ) ); ?>">
				<div class="gc__pic"<?php if ( $picture ) { echo ' ' . cyberdat_guide_scene_attributes( 'card', $picture ); } // Escaped there. ?>><?php
				if ( $picture ) : ?><img src="<?php echo esc_url( cyberdat_guide_still( $picture['name'] ) ); ?>" width="1200" height="675" alt="" loading="<?php echo $i < 3 ? 'eager' : 'lazy'; ?>" decoding="async"><?php
				elseif ( has_post_thumbnail( $guide ) ) : echo wp_get_attachment_image( get_post_thumbnail_id( $guide ), 'large', false, array( 'alt' => '' ) );
				endif; ?><span class="gc__n"><?php echo (int) ( $i + 1 ); ?></span></div>
				<div class="gc__in"><h2><?php echo esc_html( cyberdat_guide_title( $guide ) ); ?></h2><p><?php echo esc_html( $entry['card'] ?? wp_strip_all_tags( $guide->post_excerpt ) ); ?></p>
					<p class="gc__meta"><?php foreach ( array_filter( array( cyberdat_guide_steps( $guide ), implode( ', ', $entry['needs'] ?? array() ) ) ) as $fact ) : ?><span><?php echo esc_html( $fact ); ?></span><?php endforeach; ?></p></div>
			</a></article>
		<?php endforeach; ?>
	</div>
	<?php
else :
	cyberdat_empty( __( 'No guides published yet.', 'cyberdat' ), __( 'New guides appear here as soon as an editor publishes them.', 'cyberdat' ) );
endif;
get_footer();
