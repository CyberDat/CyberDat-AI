<?php
/** One guide, /guides/SLUG/ (inc/guides.php): label, headline, large picture, contents beside the text, "Read next". */
defined( 'ABSPATH' ) || exit;
get_header();
while ( have_posts() ) :
	the_post();
	$guide    = get_post();
	$entry    = cyberdat_guide_entry( $guide );
	$steps    = cyberdat_guide_steps( $guide );
	$hero     = cyberdat_guide_figure( $entry['hero'] ?? '', true );
	$content  = cyberdat_readers_article( apply_filters( 'the_content', get_the_content() ) ); // Core content filters render trusted blocks and permitted post HTML.
	$contents = cyberdat_guide_contents( $content );
	$next     = cyberdat_guide_next( $guide );
	?>
	<article id="post-<?php the_ID(); ?>" <?php post_class( 'cg' ); ?>>
		<div class="head">
			<div class="meta"><span class="badge"><?php esc_html_e( 'GUIDE', 'cyberdat' ); ?></span><time datetime="<?php echo esc_attr( get_the_date( 'Y-m-d' ) ); ?>"><?php echo esc_html( get_the_date( 'j F Y' ) ); ?></time><?php if ( $steps ) : ?><span><?php echo esc_html( $steps ); ?></span><?php endif; ?></div>
			<h1><?php echo esc_html( cyberdat_guide_title( $guide ) ); ?></h1>
			<?php if ( has_excerpt() ) : ?><p class="dek"><?php echo esc_html( html_entity_decode( wp_strip_all_tags( $guide->post_excerpt ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ); ?></p><?php endif; ?>
			<p class="by"><?php echo esc_html( CYBERDAT_BYLINE . ' · Written with AI · Reviewed by a human editor' ); ?></p>
		</div>
		<?php echo $hero ?: cyberdat_article_cover( $guide ); // Escaped there. ?>
		<div class="grid">
			<?php if ( $contents ) : ?><nav class="toc" aria-labelledby="cg-toc"><b id="cg-toc"><?php esc_html_e( 'In this guide', 'cyberdat' ); ?></b><?php foreach ( $contents as $id => $label ) : ?><a href="#<?php echo esc_attr( $id ); ?>"><?php echo esc_html( $label ); ?></a><?php endforeach; ?></nav><?php endif; ?>
			<div class="text">
				<?php echo $content; // phpcs:ignore WordPress.Security.EscapeOutput -- filtered by core above. ?>
				<?php if ( $next ) : ?><section aria-labelledby="cg-next"><h2 id="cg-next"><?php esc_html_e( 'Read next', 'cyberdat' ); ?></h2><ul class="more"><?php foreach ( $next as list( $kind, $name, $url ) ) : ?><li><a href="<?php echo esc_url( $url ); ?>"><span><?php echo esc_html( $kind ); ?></span><?php echo esc_html( $name ); ?></a></li><?php endforeach; ?></ul></section><?php endif; ?>
			</div>
		</div>
	</article>
	<?php
endwhile;
get_footer();
