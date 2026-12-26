<?php
/** Lead story with its cover, and the newest signals from the cached sources. $args: story. */
defined( 'ABSPATH' ) || exit;
$story     = $args['story'] ?? null;
$kev       = $story ? cyberdat_story_kev( $story ) : '';
$data      = cyberdat_home_projection();
$signals   = cyberdat_home_signals();
$intel     = get_page_by_path( 'threat-intelligence' );
?>
<p class="cd-tagline"><?php esc_html_e( 'Understand the threat. Stay ahead of it.', 'cyberdat' ); ?></p>
<div class="home-hero">
	<?php if ( $story ) : ?>
		<article class="cd-card home-lead" data-post-id="<?php echo esc_attr( $story->ID ); ?>">
			<?php cyberdat_cover( $story, array( 'eager' => true, 'size' => 'large', 'sizes' => '(min-width: 80rem) 740px, (min-width: 60rem) 60vw, 92vw' ) ); ?>
			<div class="cd-card__body">
				<p class="cd-badges"><?php $kev ? cyberdat_badge( /* translators: %s: CVE id. */ sprintf( __( 'Top threat · %s is in CISA KEV', 'cyberdat' ), $kev ), 'alert' ) : cyberdat_badge( __( 'Top story', 'cyberdat' ) ); ?></p>
				<h1 class="cd-card__title"><a href="<?php echo esc_url( get_permalink( $story ) ); ?>"><?php echo esc_html( get_the_title( $story ) ); ?></a></h1>
				<p class="cd-card__excerpt"><?php echo esc_html( wp_trim_words( wp_strip_all_tags( strip_shortcodes( get_the_excerpt( $story ) ) ), 34 ) ); ?></p>
				<p class="home-lead__actions"><span class="cd-button" aria-hidden="true"><?php esc_html_e( 'Read the story', 'cyberdat' ); ?></span><a class="cd-button cd-button--quiet" href="#am-i-affected"><?php esc_html_e( 'Am I affected?', 'cyberdat' ); ?></a></p>
			</div>
		</article>
	<?php else : ?>
		<div class="cd-panel home-lead"><h1><?php esc_html_e( 'Cybersecurity news, explained', 'cyberdat' ); ?></h1><?php cyberdat_empty( __( 'No published stories yet.', 'cyberdat' ), __( 'The first story will appear here.', 'cyberdat' ) ); ?></div>
	<?php endif; ?>
	<section class="cd-panel home-signals" aria-labelledby="signals-heading">
		<div class="home-signals__head"><h2 id="signals-heading"><?php esc_html_e( 'Threat signals', 'cyberdat' ); ?></h2>
			<?php if ( $data ) : ?><p><?php esc_html_e( 'Data as of', 'cyberdat' ); ?> <time datetime="<?php echo esc_attr( gmdate( DATE_W3C, (int) $data['generated_at'] ) ); ?>"><?php echo esc_html( gmdate( 'M j, H:i', (int) $data['generated_at'] ) . ' UTC' ); ?></time></p><?php endif; ?></div>
		<?php if ( $signals ) : ?>
			<ol class="cd-signals">
				<?php foreach ( $signals as $row ) : $external = 'story' !== $row['kind']; ?>
					<li class="cd-signal<?php echo ( $row['exploited'] ? ' is-exploited' : '' ) . ( $row['first'] ? '' : ' is-extra' ); ?>"><div><span class="cd-signal__label"><?php echo esc_html( $row['label'] ); ?></span><a href="<?php echo esc_url( $row['url'] ); ?>"<?php echo $external ? ' rel="noopener noreferrer"' : ''; ?>><?php echo esc_html( $row['title'] ); ?></a><?php if ( '' !== $row['danger'] ) : ?><span class="cd-signal__danger"><?php echo esc_html( $row['danger'] ); ?></span><?php endif; ?></div><time datetime="<?php echo esc_attr( gmdate( 'Y-m-d', $row['time'] ) ); ?>"><?php echo esc_html( gmdate( 'M j', $row['time'] ) ); ?></time></li>
				<?php endforeach; ?>
			</ol>
		<?php else : cyberdat_empty( __( 'No signals right now.', 'cyberdat' ), __( 'Verified source data is unavailable. Nothing is estimated in its place.', 'cyberdat' ) ); endif; ?>
		<?php if ( $signals && ! $data ) : ?><p class="home-signals__note"><?php esc_html_e( 'CISA, NVD and advisory data is unavailable at the moment.', 'cyberdat' ); ?></p><?php endif; ?>
		<?php if ( $intel && 'publish' === $intel->post_status ) : ?><p class="cd-panel__more"><a href="<?php echo esc_url( cyberdat_intelligence_url() ); ?>"><?php esc_html_e( 'All signals in Threat Intelligence', 'cyberdat' ); ?> <span aria-hidden="true">→</span></a></p><?php endif; ?>
	</section>
</div>
