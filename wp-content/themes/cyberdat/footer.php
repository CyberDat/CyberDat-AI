<?php
/** Shared footer. */
defined( 'ABSPATH' ) || exit;
?>
</main>
<footer class="site-footer">
	<div class="container footer-layout">
		<div><p class="footer-brand"><?php echo esc_html__( 'CyberDat', 'cyberdat' ); ?></p><?php if ( 'staging' === wp_get_environment_type() ) : ?><span class="environment-badge"><?php esc_html_e( 'Staging', 'cyberdat' ); ?></span><?php endif; ?><p class="footer-tagline"><?php esc_html_e( 'Cybersecurity News, Analysis & Learning', 'cyberdat' ); ?></p></div>
		<?php if ( has_nav_menu( 'footer' ) ) : ?>
			<nav aria-label="<?php esc_attr_e( 'Footer navigation', 'cyberdat' ); ?>">
				<?php wp_nav_menu( array( 'theme_location' => 'footer', 'container' => false, 'menu_class' => 'footer-menu', 'depth' => 1, 'fallback_cb' => false ) ); ?>
			</nav>
		<?php endif; ?>
		<?php $legal = cyberdat_footer_pages(); if ( $legal ) : ?>
			<nav class="footer-legal" aria-label="<?php esc_attr_e( 'Legal and policies', 'cyberdat' ); ?>"><ul class="footer-menu"><?php foreach ( $legal as $link ) : ?><li><a href="<?php echo esc_url( $link[1] ); ?>"><?php echo esc_html( $link[0] ); ?></a></li><?php endforeach; ?></ul></nav>
		<?php endif; ?>
		<p class="copyright">
			<a class="footer-promise" href="<?php echo esc_url( home_url( '/privacy-policy/' ) ); ?>">No cookies. No tracking. Just read.</a><br>
			<?php
			printf(
				/* translators: 1: Current year, 2: Site name. */
				esc_html__( '© %1$s %2$s. All rights reserved.', 'cyberdat' ),
				esc_html( wp_date( 'Y' ) ),
				esc_html__( 'CyberDat', 'cyberdat' )
			);
			?>
		</p>
	</div>
</footer>
<?php wp_footer(); ?>
</body>
</html>
