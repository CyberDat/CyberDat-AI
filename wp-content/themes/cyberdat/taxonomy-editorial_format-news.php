<?php
/** /news/ and its topics: the big story, the live wire, the pulse, then the cards of the list. Data: inc/news.php. */
defined( 'ABSPATH' ) || exit;
$news    = cyberdat_news_request();
$stories = array();
foreach ( $wp_query->posts as $item ) { $stories[] = cyberdat_news_story( $item, $news['rows'][ $item->ID ] ); }
$big   = 1 === $news['page'] ? array_slice( $stories, 0, $news['big'] ) : array();
$rest  = array_slice( $stories, count( $big ) );
$wire  = 1 === $news['page'] && 'ai' !== $news['topic'] ? cyberdat_live_feed_rows() : null;
get_header();
cyberdat_section_hero( ! ( count( $big ) > 1 || $wire ) ); // The Pause button of the stories stops the picture as well.
get_template_part( 'template-parts/news/hero', null, array( 'stories' => $big, 'wire' => $wire ) );
?>
<div class="nl-body">
	<?php
	if ( $rest ) { get_template_part( 'template-parts/news/tiles', null, array( 'stories' => $rest, 'title' => $news['page'] > 1 ? __( 'Older stories', 'cyberdat' ) : __( 'Latest stories', 'cyberdat' ) ) ); }
	$tiles = '' === $news['topic'] && 1 === $news['page'] ? cyberdat_news_tiles() : array();
	if ( $tiles ) :
		?>
		<section aria-labelledby="nl-topics">
			<h2 class="nl-h2" id="nl-topics"><?php esc_html_e( 'Choose your topic', 'cyberdat' ); ?></h2>
			<ul class="nl-topics" style="--tiles:<?php echo count( $tiles ); ?>">
				<?php foreach ( $tiles as $tile ) : ?>
					<li class="nl-topic"><div class="nl-topic__scene"><canvas data-scene-tile="<?php echo esc_attr( $tile['scene'] ); ?>" data-src="<?php echo esc_url( cyberdat_scene_url( $tile['scene'] ) ); ?>" aria-hidden="true"></canvas></div>
						<h3><a href="<?php echo esc_url( $tile['url'] ); ?>"><?php echo esc_html( $tile['title'] ); ?></a></h3><p><?php echo esc_html( $tile['text'] ); ?></p></li>
				<?php endforeach; ?>
			</ul>
		</section>
	<?php endif; ?>
	<?php
	if ( 1 === $news['page'] && $news['pages'] > 1 ) :
		?>
		<nav class="nl-more" aria-label="<?php esc_attr_e( 'Pages', 'cyberdat' ); ?>"><a href="<?php echo esc_url( cyberdat_news_url( $news['topic'], $news['show'], 2 ) ); ?>"><?php esc_html_e( 'Older stories', 'cyberdat' ); ?> <span aria-hidden="true">→</span></a></nav>
	<?php elseif ( $news['page'] > 1 ) : ?>
		<nav class="nl-more" aria-label="<?php esc_attr_e( 'Pages', 'cyberdat' ); ?>">
			<a href="<?php echo esc_url( cyberdat_news_url( $news['topic'], $news['show'], $news['page'] - 1 ) ); ?>"><span aria-hidden="true">←</span> <?php esc_html_e( 'Newer stories', 'cyberdat' ); ?></a>
			<span><?php echo esc_html( sprintf( /* translators: 1: page, 2: number of pages. */ __( 'Page %1$d of %2$d', 'cyberdat' ), $news['page'], $news['pages'] ) ); ?></span>
			<?php if ( $news['page'] < $news['pages'] ) : ?><a href="<?php echo esc_url( cyberdat_news_url( $news['topic'], $news['show'], $news['page'] + 1 ) ); ?>"><?php esc_html_e( 'Older stories', 'cyberdat' ); ?> <span aria-hidden="true">→</span></a><?php endif; ?>
		</nav>
	<?php endif; ?>
</div>
<?php
get_footer();
