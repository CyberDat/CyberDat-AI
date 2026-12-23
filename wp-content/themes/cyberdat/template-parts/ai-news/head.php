<?php
/** Title of the section, real time of the newest story, topics that have stories. */
defined( 'ABSPATH' ) || exit;
$topic  = is_tax( 'ai_topic' ) ? get_queried_object() : null;
$pulse  = cdan_pulse();
$topics = get_terms( array( 'taxonomy' => 'ai_topic', 'hide_empty' => true ) );
// In the order of the plugin's list, which is the editorial one.
$order  = array_flip( array_keys( cdan_topics() ) );
if ( is_array( $topics ) ) { usort( $topics, static function ( $a, $b ) use ( $order ) { return ( $order[ $a->slug ] ?? 99 ) <=> ( $order[ $b->slug ] ?? 99 ); } ); }
$home   = get_post_type_archive_link( 'ai_news' );
?>
<header class="ai-head">
	<div class="ai-head__title">
		<p class="ai-label"><?php if ( $topic ) : ?><a href="<?php echo esc_url( $home ); ?>"><?php esc_html_e( 'AI News', 'cyberdat' ); ?></a><?php else : esc_html_e( 'AI intelligence', 'cyberdat' ); endif; ?></p>
		<h1><?php echo esc_html( $topic ? $topic->name : __( 'AI News', 'cyberdat' ) ); ?></h1>
		<?php if ( ! $topic ) : ?><p class="ai-head__text"><?php esc_html_e( 'Models, agents, tools and hardware: what changed and why it matters.', 'cyberdat' ); ?></p><?php endif; ?>
	</div>
	<?php if ( $pulse && ! $topic ) : ?>
		<p class="ai-head__pulse"><?php if ( $pulse['live'] ) : ?><span class="ai-live"><?php esc_html_e( 'Live', 'cyberdat' ); ?></span><?php endif; ?>
			<span><?php esc_html_e( 'Updated', 'cyberdat' ); ?> <time datetime="<?php echo esc_attr( gmdate( DATE_W3C, $pulse['time'] ) ); ?>"><?php echo esc_html( wp_date( 'M j, Y, H:i', $pulse['time'] ) ); ?></time></span>
			<?php if ( $pulse['today'] ) : ?><span><?php echo esc_html( sprintf( /* translators: %d: number of stories. */ _n( '%d story today', '%d stories today', $pulse['today'], 'cyberdat' ), $pulse['today'] ) ); ?></span><?php endif; ?>
		</p>
	<?php endif; ?>
</header>
<?php if ( is_array( $topics ) && $topics ) : ?>
	<nav class="ai-topics" aria-label="<?php esc_attr_e( 'AI News topics', 'cyberdat' ); ?>"><ul>
		<li><a href="<?php echo esc_url( $home ); ?>"<?php echo $topic ? '' : ' aria-current="' . ( is_paged() ? 'true' : 'page' ) . '"'; ?>><?php esc_html_e( 'All', 'cyberdat' ); ?></a></li>
		<?php foreach ( $topics as $term ) : ?><li><a href="<?php echo esc_url( get_term_link( $term ) ); ?>"<?php echo $topic && $topic->term_id === $term->term_id ? ' aria-current="' . ( is_paged() ? 'true' : 'page' ) . '"' : ''; ?>><?php echo esc_html( $term->name ); ?></a></li><?php endforeach; ?>
	</ul></nav>
<?php endif; ?>
