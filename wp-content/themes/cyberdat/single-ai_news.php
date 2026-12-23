<?php
/** One AI News story (docs/ai-news/PROPOSAL.md, section 2). The fields are plain text and escaped here. */
defined( 'ABSPATH' ) || exit;
if ( ! cyberdat_ai_news_active() ) { require __DIR__ . '/index.php'; return; }
get_header();
while ( have_posts() ) :
	the_post();
	$item     = cdan_item( get_post() );
	$sections = array_intersect_key( cdan_sections( $item['type'] ), $item['sections'] );
	// A chart without a text section of its own still gets its heading; commands belong to "How to try it".
	if ( $item['numbers'] && ! isset( $sections['the_numbers'] ) ) { $sections = array_diff_key( $sections, array( 'unknowns' => 1 ) ) + array( 'the_numbers' => __( 'The numbers', 'cyberdat' ) ) + $sections; }
	if ( $item['commands'] && ! isset( $sections['how_to_try'] ) ) { $sections = array_diff_key( $sections, array( 'unknowns' => 1 ) ) + array( 'how_to_try' => __( 'How to try it', 'cyberdat' ) ) + $sections; }
	$facts    = $item['key_facts'];
	$local    = cyberdat_ai_news_local( $facts['Runs locally'] ?? '' );
	if ( null !== $local ) { unset( $facts['Runs locally'] ); }
	$caption  = has_post_thumbnail() ? trim( wp_strip_all_tags( (string) wp_get_attachment_caption( get_post_thumbnail_id() ) ) ) : '';
	$related  = cdan_related( get_post() );
	?>
	<article id="post-<?php the_ID(); ?>" <?php post_class( 'ai-article' ); ?>>
		<header class="ai-article__head">
			<nav class="ai-crumbs" aria-label="<?php esc_attr_e( 'Breadcrumbs', 'cyberdat' ); ?>"><ol><li><a href="<?php echo esc_url( get_post_type_archive_link( 'ai_news' ) ); ?>"><?php esc_html_e( 'AI News', 'cyberdat' ); ?></a></li><?php if ( $item['topic'] ) : ?><li><a href="<?php echo esc_url( get_term_link( $item['topic'] ) ); ?>"><?php echo esc_html( $item['topic']->name ); ?></a></li><?php endif; ?></ol></nav>
			<h1><?php echo esc_html( get_the_title() ); ?></h1>
			<p class="ai-article__dek"><?php echo esc_html( get_the_excerpt() ); ?></p>
			<p class="cd-meta ai-article__meta"><?php echo cyberdat_ai_news_time_tag( get_post(), get_the_date( 'M j, Y, H:i' ) ); // Escaped there. ?><span><?php echo esc_html( sprintf( /* translators: %d: minutes. */ __( '%d min read', 'cyberdat' ), cyberdat_reading_minutes( get_post() ) ) ); ?></span><span><?php echo esc_html( cyberdat_ai_news_sources_label( $item ) ); ?></span><?php if ( $item['review'] ) : ?><span class="ai-reviewed"><?php esc_html_e( 'AI-assisted · reviewed by an editor', 'cyberdat' ); ?></span><?php else : ?><span><?php esc_html_e( 'AI-assisted, not reviewed by an editor yet', 'cyberdat' ); ?></span><?php endif; ?></p>
		</header>
		<?php if ( has_post_thumbnail() ) : ?>
			<figure class="ai-article__cover"><?php cyberdat_cover( get_post(), array( 'eager' => true, 'size' => 'full', 'sizes' => '(min-width: 76rem) 1184px, 94vw' ) ); ?><?php if ( $caption ) : ?><figcaption><?php echo esc_html( $caption ); ?></figcaption><?php endif; ?></figure>
		<?php endif; ?>
		<div class="ai-article__grid">
			<div class="ai-article__main">
				<?php if ( $item['short_version'] ) : ?><section class="ai-short" aria-labelledby="ai-short"><h2 class="ai-label" id="ai-short"><?php esc_html_e( 'The short version', 'cyberdat' ); ?></h2><ul><?php foreach ( $item['short_version'] as $line ) : ?><li><?php echo esc_html( $line ); ?></li><?php endforeach; ?></ul></section><?php endif; ?>
				<?php foreach ( $sections as $key => $label ) : ?>
					<section aria-labelledby="<?php echo esc_attr( str_replace( '_', '-', $key ) ); ?>"><h2 id="<?php echo esc_attr( str_replace( '_', '-', $key ) ); ?>"><?php echo esc_html( $label ); ?></h2>
						<?php if ( 'the_numbers' === $key ) { cyberdat_ai_news_part( 'numbers', array( 'numbers' => $item['numbers'] ) ); } ?>
						<?php foreach ( $item['sections'][ $key ] ?? array() as $text ) : ?><p><?php echo esc_html( $text ); ?></p><?php endforeach; ?>
						<?php if ( 'how_to_try' === $key && $item['commands'] ) : ?><pre tabindex="0"><code><?php echo esc_html( $item['commands'] ); ?></code></pre><?php endif; ?>
					</section>
				<?php endforeach; ?>
				<?php if ( $item['sources'] ) : ?>
					<section aria-labelledby="sources"><h2 id="sources"><?php esc_html_e( 'Sources', 'cyberdat' ); ?></h2><ol class="ai-sources"><?php foreach ( $item['sources'] as $source ) : ?><li><a href="<?php echo esc_url( $source['url'], array( 'https' ) ); ?>" rel="noopener noreferrer"><?php echo esc_html( $source['title'] ); ?></a> <span><?php echo esc_html( implode( ' · ', array_filter( array( $source['publisher'], cdan_source_roles()[ $source['role'] ] ?? '', $source['published'] ? cyberdat_ai_news_fact( $source['published'] ) : '' ) ) ) ); ?></span></li><?php endforeach; ?></ol></section>
				<?php endif; ?>
			</div>
			<aside class="ai-article__side" aria-label="<?php esc_attr_e( 'Key facts and contents', 'cyberdat' ); ?>">
				<?php if ( $facts || null !== $local ) : ?>
					<section class="ai-panel" aria-labelledby="ai-facts"><h2 class="ai-label" id="ai-facts"><?php esc_html_e( 'Key facts', 'cyberdat' ); ?></h2>
						<dl class="ai-facts"><?php foreach ( $facts as $field => $value ) : ?><div><dt><?php echo esc_html( $field ); ?></dt><dd><?php echo esc_html( cyberdat_ai_news_fact( $value ) ); ?></dd></div><?php endforeach; ?></dl>
						<?php if ( null !== $local ) : $detail = trim( preg_replace( '/^(yes|no)\b[\s,.:;–-]*/i', '', $item['key_facts']['Runs locally'] ) ); ?><p class="ai-local<?php echo $local ? ' is-local' : ''; ?>"><b><?php $local ? esc_html_e( 'Runs locally', 'cyberdat' ) : esc_html_e( 'Does not run locally', 'cyberdat' ); ?></b><?php if ( $detail ) : ?><span><?php echo esc_html( $detail ); ?></span><?php endif; ?></p><?php endif; ?>
					</section>
				<?php endif; ?>
				<?php if ( count( $sections ) > 1 ) : ?>
					<nav class="ai-panel ai-contents" aria-labelledby="ai-contents"><h2 class="ai-label" id="ai-contents"><?php esc_html_e( 'In this story', 'cyberdat' ); ?></h2><ol><?php foreach ( $sections as $key => $label ) : ?><li><a href="#<?php echo esc_attr( str_replace( '_', '-', $key ) ); ?>"><?php echo esc_html( $label ); ?></a></li><?php endforeach; ?></ol></nav>
				<?php endif; ?>
				<div class="ai-share" data-share data-copied="<?php esc_attr_e( 'Link copied', 'cyberdat' ); ?>" hidden><button type="button" data-share-copy><?php esc_html_e( 'Copy link', 'cyberdat' ); ?></button><button type="button" data-share-native hidden><?php esc_html_e( 'Share', 'cyberdat' ); ?></button><span class="screen-reader-text" role="status"></span></div>
			</aside>
		</div>
	</article>
	<?php if ( $related ) : ?><section class="ai-block ai-related" aria-labelledby="ai-related"><div class="cd-section-head"><h2 id="ai-related"><?php esc_html_e( 'Related stories', 'cyberdat' ); ?></h2></div><?php cyberdat_component( 'feed', array( 'stories' => $related ) ); ?></section><?php endif; ?>
	<?php
	cyberdat_ai_news_part( 'newsletter' );
endwhile;
get_footer();
