<?php
/** Tool card of the hub and the home page. $tool (or $args['tool']): catalogue entry plus ready_url. */
defined( 'ABSPATH' ) || exit;
$tool = $args['tool'] ?? $tool ?? null;
if ( ! is_array( $tool ) ) { return; }
$url      = $tool['ready_url'] ?? '';
$visual   = '/assets/images/tools-hub/' . basename( $tool['slug'] ) . '.svg';
$text     = function_exists( 'cyberdat_tool_preview' ) ? cyberdat_tool_preview( $tool['slug'] ) : null;
$preview  = $url ? $text : null; // A planned tool has no output to show: it keeps its drawing.
$question = $text['question'] ?? '';
$art      = __DIR__ . '/../tool-art/' . basename( $tool['slug'] ) . '.svg'; // Inline, so that the card's state can play it.
?>
<article class="cyberdat-tool-card tools-roadmap-card<?php echo $url ? ' is-available' : ''; ?>" data-tool-category="<?php echo esc_attr( $tool['category_slug'] ); ?>" data-tool-slug="<?php echo esc_attr( $tool['slug'] ); ?>"<?php echo $preview ? ' data-in-view' : ''; ?>>
	<div class="tools-card-top"><span class="tools-status"><?php echo $url ? esc_html__( 'Available', 'cyberdat' ) : esc_html__( 'Coming soon', 'cyberdat' ); ?></span><span class="tools-card-category"><?php echo esc_html( $tool['category'] ); ?></span></div>
	<figure class="tools-card-visual<?php echo $preview ? ' tools-card-visual--term' : ''; ?>">
		<?php if ( $preview ) : ?>
			<div class="tool-term" aria-hidden="true"><span class="tool-term__dots"><i></i><i></i><i></i></span><p class="tool-term__in"><?php foreach ( $preview['input'] as $part ) { echo is_array( $part ) ? '<mark>' . esc_html( $part[0] ) . '</mark>' : esc_html( $part ); } ?></p><p class="tool-term__out"><?php echo esc_html( $preview['result'] ); ?></p><p class="tool-term__note"><?php echo esc_html( $preview['note'] ); ?></p></div>
			<?php if ( is_file( $art ) ) { readfile( $art ); } // phpcs:ignore WordPress.WP.AlternativeFunctions -- static markup of the theme ?>
		<?php elseif ( is_file( get_theme_file_path( $visual ) ) ) : ?>
			<img src="<?php echo esc_url( get_theme_file_uri( $visual ) ); ?>" width="480" height="260" alt="" aria-hidden="true" decoding="async" loading="lazy">
		<?php else : ?>
			<svg viewBox="0 0 24 24" width="96" height="96" aria-hidden="true" focusable="false"><path d="<?php echo esc_attr( $tool['icon_path'] ); ?>" /></svg>
		<?php endif; ?>
		<?php if ( $url ) : ?><figcaption><?php esc_html_e( 'Illustrative preview · not live results', 'cyberdat' ); ?></figcaption><?php endif; ?>
	</figure>
	<div class="tools-card-copy">
		<h3><?php if ( $url ) : ?><a class="tools-card-link" href="<?php echo esc_url( $url ); ?>"><?php echo esc_html( $tool['title'] ); ?></a><?php else : ?><?php echo esc_html( $tool['title'] ); ?><?php endif; ?></h3>
		<?php if ( $question ) : ?><p class="tools-card-question"><?php echo esc_html( $question ); ?></p><?php endif; ?>
		<p class="tools-card-description"><?php echo esc_html( $tool['description'] ); ?></p>
		<div class="tools-card-footer"><?php if ( $url ) : ?><span class="tools-card-action" aria-hidden="true"><?php esc_html_e( 'Open tool', 'cyberdat' ); ?><span class="tools-card-arrow">↗</span></span><?php else : ?><p class="tools-card-release"><?php if ( isset( $tool['kind'] ) && 'utility' === $tool['kind'] ) : esc_html_e( 'Quick utility', 'cyberdat' ); else : printf( esc_html__( 'Phase %1$d · Release %2$s', 'cyberdat' ), (int) $tool['phase'], esc_html( $tool['release'] ) ); endif; ?></p><?php endif; ?></div>
	</div>
</article>
