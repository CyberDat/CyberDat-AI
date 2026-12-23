<?php
/** Gutenberg content. Posts get the article header, cover and side column; pages stay plain. */
defined( 'ABSPATH' ) || exit;
$is_post  = is_singular( 'post' );
$story    = get_post();
$kev      = $is_post ? cyberdat_story_kev( $story ) : '';
$category = $is_post ? cyberdat_editorial_category( $story->ID ) : '';
$cover_id = $is_post ? get_post_thumbnail_id() : 0;
// An article that shows its featured image in the text already does not get it twice.
$cover    = $cover_id && ! str_contains( $story->post_content, 'wp-image-' . $cover_id . '"' ) && ! str_contains( $story->post_content, 'wp-image-' . $cover_id . ' ' );
?>
<article id="post-<?php the_ID(); ?>" <?php post_class( $is_post ? 'cd-article' : '' ); ?>>
	<header class="entry-header">
		<?php if ( $is_post ) : ?><p class="cd-badges"><?php cyberdat_badge( cyberdat_editorial_format( $story->ID ) ); if ( $kev ) { cyberdat_badge( /* translators: %s: CVE id. */ sprintf( __( '%s is in CISA KEV', 'cyberdat' ), $kev ), 'alert' ); } ?></p><?php endif; ?>
		<h1><?php echo esc_html( get_the_title() ); ?></h1>
		<?php if ( $is_post ) : ?>
			<?php if ( has_excerpt() ) : ?><p class="cd-article__dek"><?php echo esc_html( wp_strip_all_tags( get_the_excerpt() ) ); ?></p><?php endif; ?>
			<p class="cd-meta"><?php if ( $category ) : ?><span><?php echo esc_html( $category ); ?></span><?php endif; ?><time datetime="<?php echo esc_attr( get_the_date( DATE_W3C ) ); ?>"><?php echo esc_html( get_the_date( 'M j, Y' ) ); ?></time><span><?php echo esc_html( sprintf( /* translators: %d: minutes. */ __( '%d min read', 'cyberdat' ), cyberdat_reading_minutes( $story ) ) ); ?></span></p>
		<?php endif; ?>
	</header>
	<?php if ( $cover ) { cyberdat_cover( $story, array( 'eager' => true, 'size' => 'large', 'sizes' => '(min-width: 64rem) 820px, 92vw' ) ); } ?>
	<div class="entry-content prose">
		<?php
		// Core content filters render trusted blocks and permitted post HTML.
		the_content();
		wp_link_pages( array( 'before' => '<nav class="page-links" aria-label="' . esc_attr__( 'Article pages', 'cyberdat' ) . '">', 'after' => '</nav>' ) );
		?>
	</div>
	<?php if ( $is_post ) { cyberdat_tools_hub_link(); } ?>
</article>
