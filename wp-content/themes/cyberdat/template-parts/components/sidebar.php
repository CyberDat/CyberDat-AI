<?php
/** Side column of an article: what is published, nothing guessed. $args: exclude (current post id). */
defined( 'ABSPATH' ) || exit;
$latest = cyberdat_stories( 5, array( (int) ( $args['exclude'] ?? 0 ) ) );
$tools  = array_slice( cyberdat_available_tools(), 0, 4 );
$hub    = get_page_by_path( 'tools' );
if ( ! $latest && ! $tools ) { return; }
?>
<aside class="cd-sidebar" aria-label="<?php esc_attr_e( 'More from CyberDat', 'cyberdat' ); ?>">
	<?php if ( $latest ) : ?>
		<section class="cd-panel" aria-labelledby="cd-side-latest"><h2 id="cd-side-latest"><?php esc_html_e( 'Latest stories', 'cyberdat' ); ?></h2><?php cyberdat_component( 'list', array( 'stories' => $latest ) ); ?></section>
	<?php endif; ?>
	<?php if ( $tools ) : ?>
		<section class="cd-panel" aria-labelledby="cd-side-tools"><h2 id="cd-side-tools"><?php esc_html_e( 'Free tools', 'cyberdat' ); ?></h2>
			<ul class="cd-list"><?php foreach ( $tools as $tool ) : ?><li><a href="<?php echo esc_url( $tool['ready_url'] ); ?>"><?php echo esc_html( $tool['title'] ); ?></a></li><?php endforeach; ?></ul>
			<?php if ( $hub && 'publish' === $hub->post_status ) : ?><p class="cd-panel__more"><a href="<?php echo esc_url( get_permalink( $hub ) ); ?>"><?php esc_html_e( 'All tools', 'cyberdat' ); ?> <span aria-hidden="true">→</span></a></p><?php endif; ?>
		</section>
	<?php endif; ?>
</aside>
