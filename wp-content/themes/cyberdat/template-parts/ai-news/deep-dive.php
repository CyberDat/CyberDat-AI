<?php
/** The newest story an editor marked as deep dive, with its chart when it has one. */
defined( 'ABSPATH' ) || exit;
$post_item = cdan_deep_dive();
if ( ! $post_item ) { return; }
$item = cdan_item( $post_item );
?>
<section class="ai-deep<?php echo $item['numbers'] ? ' has-numbers' : ''; ?>" aria-labelledby="ai-deep">
	<div>
		<p class="ai-label"><?php echo esc_html( __( 'Deep dive', 'cyberdat' ) . ( $item['topic'] ? ' · ' . $item['topic']->name : '' ) ); ?></p>
		<h2 id="ai-deep"><?php echo esc_html( get_the_title( $post_item ) ); ?></h2>
		<p><?php echo esc_html( get_the_excerpt( $post_item ) ); ?></p>
		<a class="ai-deep__link" href="<?php echo esc_url( get_permalink( $post_item ) ); ?>" aria-describedby="ai-deep"><?php esc_html_e( 'Read the story', 'cyberdat' ); ?></a>
	</div>
	<?php cyberdat_ai_news_part( 'numbers', array( 'numbers' => $item['numbers'] ) ); ?>
</section>
