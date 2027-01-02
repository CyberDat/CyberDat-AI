<?php
/** Archive and search card: posts use the shared story card, other types a plain one. */
defined( 'ABSPATH' ) || exit;
$level = is_search() ? 3 : 2; // The page of search results has a heading for its sections.
if ( in_array( get_post_type(), array( 'post', 'ai_news' ), true ) ) {
	cyberdat_component( 'card', array( 'story' => get_post(), 'heading' => $level, 'excerpt' => 28 ) );
	return;
}
?>
<article id="post-<?php the_ID(); ?>" <?php post_class( 'content-card' ); ?>>
	<h<?php echo (int) $level; ?> class="content-card__title"><a href="<?php the_permalink(); ?>"><?php echo esc_html( get_the_title() ); ?></a></h<?php echo (int) $level; ?>>
	<div class="entry-summary"><?php the_excerpt(); ?></div>
</article>
