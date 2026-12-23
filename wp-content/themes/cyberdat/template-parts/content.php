<?php
/** Archive and search card: posts use the shared story card, other types a plain one. */
defined( 'ABSPATH' ) || exit;
if ( in_array( get_post_type(), array( 'post', 'ai_news' ), true ) ) {
	cyberdat_component( 'card', array( 'story' => get_post(), 'heading' => 2, 'excerpt' => 28 ) );
	return;
}
?>
<article id="post-<?php the_ID(); ?>" <?php post_class( 'content-card' ); ?>>
	<h2 class="content-card__title"><a href="<?php the_permalink(); ?>"><?php echo esc_html( get_the_title() ); ?></a></h2>
	<div class="entry-summary"><?php the_excerpt(); ?></div>
</article>
