<?php
/** Lead story with its cover, and the newest signals from the cached sources. $args: story. */
defined( 'ABSPATH' ) || exit;
$story     = $args['story'] ?? null;
$kev       = $story ? cyberdat_story_kev( $story ) : '';
$product   = ! $story ? '' : ( 'ai_news' === $story->post_type && function_exists( 'cdan_item' ) ? cyberdat_ai_news_product( cdan_item( $story ) ) : cyberdat_story_product( $story->post_content ) );
$signals   = cyberdat_live_feed_rows();
$intel     = get_page_by_path( 'threat-intelligence' );
?>
<p class="cd-tagline"><?php esc_html_e( 'Understand the threat. Stay ahead of it.', 'cyberdat' ); ?></p>
<div class="home-hero">
	<?php if ( $story ) : ?>
		<article class="cd-card home-lead" data-post-id="<?php echo esc_attr( $story->ID ); ?>">
			<?php cyberdat_cover( $story, array( 'eager' => true, 'logo' => false, 'size' => 'large', 'sizes' => '(min-width: 80rem) 740px, (min-width: 60rem) 60vw, 92vw' ) ); ?>
			<div class="cd-card__body">
				<?php echo cyberdat_news_logo( $story ); // Escaped there. ?>
				<p class="cd-badges"><?php $kev ? cyberdat_badge( /* translators: %s: CVE id. */ sprintf( __( 'Top threat · %s is in CISA KEV', 'cyberdat' ), $kev ), 'alert' ) : cyberdat_badge( __( 'Top story', 'cyberdat' ) ); ?></p>
				<h1 class="cd-card__title"><a href="<?php echo esc_url( get_permalink( $story ) ); ?>"><?php echo cyberdat_headline( html_entity_decode( get_the_title( $story ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ), $product ); // Escaped there. ?></a></h1>
				<p class="cd-card__excerpt"><?php echo esc_html( cyberdat_teaser( $story, 34 ) ); ?></p>
				<p class="home-lead__actions"><span class="cd-button" aria-hidden="true"><?php esc_html_e( 'Read the story', 'cyberdat' ); ?></span><a class="cd-button cd-button--quiet" href="#am-i-affected"><?php esc_html_e( 'Am I affected?', 'cyberdat' ); ?></a></p>
			</div>
		</article>
	<?php else : ?>
		<div class="cd-panel home-lead"><h1><?php esc_html_e( 'Cybersecurity news, explained', 'cyberdat' ); ?></h1><?php cyberdat_empty( __( 'No published stories yet.', 'cyberdat' ), __( 'The first story will appear here.', 'cyberdat' ) ); ?></div>
	<?php endif; ?>
	<section class="cd-panel home-signals" aria-labelledby="signals-heading" data-live-scope>
		<div class="home-signals__head"><h2 id="signals-heading"><?php esc_html_e( 'LIVE · threat feed', 'cyberdat' ); ?></h2>
			<?php if ( $signals ) : $fresh = cyberdat_live_feed_fresh(); ?><p><button type="button" class="home-signals__pause" data-live-pause data-label-pause="<?php esc_attr_e( 'Pause', 'cyberdat' ); ?>" data-label-play="<?php esc_attr_e( 'Play', 'cyberdat' ); ?>" hidden><?php esc_html_e( 'Pause', 'cyberdat' ); ?></button> <span class="home-signals__state<?php echo $fresh ? '' : ' is-late'; ?>" data-live-state data-fresh="<?php esc_attr_e( 'updating', 'cyberdat' ); ?>" data-late="<?php esc_attr_e( 'delayed', 'cyberdat' ); ?>"><?php echo $fresh ? esc_html__( 'updating', 'cyberdat' ) : esc_html__( 'delayed', 'cyberdat' ); ?></span></p><?php endif; ?></div>
		<?php if ( $signals ) : cyberdat_live_feed_list( $signals, 6, __( 'Records of official sources, newest first', 'cyberdat' ) ); else : cyberdat_empty( __( 'No signals right now.', 'cyberdat' ), __( 'Verified source data is unavailable. Nothing is estimated in its place.', 'cyberdat' ) ); endif; ?>
		<?php if ( $intel && 'publish' === $intel->post_status ) : ?><p class="cd-panel__more"><a href="<?php echo esc_url( cyberdat_intelligence_url() ); ?>"><?php esc_html_e( 'All signals in Threat Intelligence', 'cyberdat' ); ?> <span aria-hidden="true">→</span></a></p><?php endif; ?>
	</section>
</div>
