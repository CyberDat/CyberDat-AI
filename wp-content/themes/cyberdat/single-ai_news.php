<?php
/** One AI News story (mockup of 29.12.2026). The fields are plain text and escaped here; a block without data is left out. */
defined( 'ABSPATH' ) || exit;
if ( ! cyberdat_ai_news_active() ) { require __DIR__ . '/index.php'; return; }
get_header();
while ( have_posts() ) :
	the_post();
	$item     = cdan_item( get_post() );
	$sections = array_intersect_key( cdan_sections( $item['type'] ), $item['sections'] );
	$unknowns = $item['sections']['unknowns'] ?? array();
	unset( $sections['unknowns'] );
	// A chart without a text section of its own still gets its heading; commands belong to "How to try it".
	if ( $item['numbers'] && ! isset( $sections['the_numbers'] ) ) { $sections['the_numbers'] = __( 'The numbers', 'cyberdat' ); }
	if ( $item['commands'] && ! isset( $sections['how_to_try'] ) ) { $sections['how_to_try'] = __( 'How to try it', 'cyberdat' ); }
	$term    = $item['term'] ?? null;
	$drawn   = has_post_thumbnail() && cyberdat_is_ai_picture( get_post_thumbnail_id() );
	$caption = has_post_thumbnail() && ! $drawn ? trim( wp_strip_all_tags( (string) wp_get_attachment_caption( get_post_thumbnail_id() ) ) ) : '';
	ob_start();
	?>
	<article id="post-<?php the_ID(); ?>" <?php post_class( 'ai-article' ); ?>>
		<header class="ai-article__head">
			<p class="ai-article__meta"><span class="ai-chip is-ai"><?php esc_html_e( 'AI', 'cyberdat' ); ?></span><?php if ( $item['label'] ) : ?><span class="ai-chip"><?php echo esc_html( $item['label'] ); ?></span><?php endif; ?><span class="ai-article__read"><?php echo esc_html( sprintf( /* translators: %d: minutes. */ __( 'AI News · %d min read', 'cyberdat' ), cyberdat_reading_minutes( get_post() ) ) ); ?></span></p>
			<h1><?php echo cyberdat_ai_news_headline( $item ); // Escaped there. ?></h1>
			<p class="ai-article__dek"><?php echo esc_html( html_entity_decode( get_the_excerpt(), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ); ?></p>
			<p class="ai-article__by"><?php esc_html_e( 'CyberDat Editorial', 'cyberdat' ); ?> · <?php $item['review'] ? esc_html_e( 'Reviewed by a human editor', 'cyberdat' ) : esc_html_e( 'AI-assisted, not reviewed by an editor yet', 'cyberdat' ); if ( $drawn ) { echo ' · ' . esc_html__( 'AI illustration', 'cyberdat' ); } ?> ·&nbsp;<time datetime="<?php echo esc_attr( get_the_date( DATE_W3C ) ); ?>"><?php echo esc_html( get_the_date( 'j M Y' ) ); ?></time></p>
		</header>
		<?php if ( has_post_thumbnail() ) : ?>
			<figure class="ai-article__cover"><?php cyberdat_cover( get_post(), array( 'words' => true, 'eager' => true, 'size' => 'full', 'sizes' => '(min-width: 76rem) 1184px, 94vw' ) ); ?><?php if ( $caption ) : ?><figcaption><?php echo esc_html( $caption ); ?></figcaption><?php endif; ?></figure>
		<?php endif; ?>
		<div class="ai-article__grid">
			<?php if ( $item['short_version'] ) : ?><section class="ai-short" aria-labelledby="in-30-seconds"><h2 class="ai-label" id="in-30-seconds"><?php esc_html_e( 'In 30 seconds', 'cyberdat' ); ?></h2><ul><?php foreach ( $item['short_version'] as $line ) : ?><li><?php echo esc_html( $line ); ?></li><?php endforeach; ?></ul></section><?php endif; ?>
			<?php if ( $item['key_facts'] || $term ) : ?>
				<aside class="ai-article__side" aria-label="<?php esc_attr_e( 'Key facts', 'cyberdat' ); ?>">
					<?php if ( $item['key_facts'] ) : ?><dl class="ai-facts"><?php foreach ( cyberdat_ai_news_facts( $item ) as $field => $value ) : ?><div><dt><?php echo esc_html( $field ); ?></dt><dd<?php echo 'Runs locally' === $field && preg_match( '/^yes\b/i', $value ) ? ' class="is-yes"' : ''; ?>><?php echo esc_html( cyberdat_ai_news_fact( $value ) ); ?></dd></div><?php endforeach; ?></dl><?php endif; ?>
					<?php if ( $term ) : ?><section class="ai-term" aria-labelledby="ai-term"><h2 class="ai-label" id="ai-term"><?php echo esc_html( $term['name'] ); ?></h2><p><?php echo esc_html( $term['text'] ); ?></p></section><?php endif; ?>
				</aside>
			<?php endif; ?>
			<div class="ai-article__main">
				<?php foreach ( $sections as $key => $label ) : $id = str_replace( '_', '-', $key ); ?>
					<section aria-labelledby="<?php echo esc_attr( $id ); ?>"><h2 id="<?php echo esc_attr( $id ); ?>"><?php echo esc_html( $label ); ?></h2>
						<?php if ( 'the_numbers' === $key ) { get_template_part( 'template-parts/ai-news/numbers', null, array( 'numbers' => $item['numbers'] ) ); } ?>
						<?php foreach ( $item['sections'][ $key ] ?? array() as $text ) : ?><p><?php echo esc_html( $text ); ?></p><?php endforeach; ?>
						<?php if ( 'how_to_try' === $key && $item['commands'] ) : ?><pre tabindex="0"><code><?php echo esc_html( $item['commands'] ); ?></code></pre><?php endif; ?>
					</section>
				<?php endforeach; ?>
				<?php if ( $unknowns ) : ?><section class="ai-unknowns" aria-labelledby="unknowns"><h2 class="ai-label" id="unknowns"><?php echo esc_html( cdan_sections( $item['type'] )['unknowns'] ); ?></h2><?php foreach ( $unknowns as $text ) : ?><p><?php echo esc_html( $text ); ?></p><?php endforeach; ?></section><?php endif; ?>
				<?php if ( $item['sources'] ) : ?>
					<section aria-labelledby="sources"><h2 id="sources"><?php esc_html_e( 'Sources', 'cyberdat' ); ?></h2><ol class="ai-sources"><?php foreach ( $item['sources'] as $source ) : $from = implode( ', ', array_filter( array( $source['publisher'], $source['published'] ? cyberdat_ai_news_fact( $source['published'] ) : '' ) ) ); ?><li><a href="<?php echo esc_url( $source['url'], array( 'https' ) ); ?>" rel="noopener noreferrer"><?php echo esc_html( $source['title'] ); ?></a><?php echo $from ? ' — ' . esc_html( $from ) : ''; ?></li><?php endforeach; ?></ol></section>
				<?php endif; ?>
			</div>
		</div>
	</article>
	<?php
	echo cyberdat_readers_article( ob_get_clean(), array_merge( array( cyberdat_ai_news_product( $item ) ), array_values( array_intersect_key( $item['key_facts'], array_flip( array( 'Maker', 'Project', 'Standard' ) ) ) ), array_column( $item['sources'], 'publisher' ) ) ); // Escaped above.
endwhile;
get_footer();
