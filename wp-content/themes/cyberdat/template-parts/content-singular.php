<?php
/** Pages and other single content; posts use single-post.php. The text of a legal page is a file of the theme (inc/legal.php). */
defined( 'ABSPATH' ) || exit;
$legal = cyberdat_legal_key( get_the_ID() );
?>
<article id="post-<?php the_ID(); ?>" <?php post_class(); ?>>
	<header class="entry-header"><h1><?php echo esc_html( $legal ? cyberdat_legal_pages()[ $legal ]['title'] : get_the_title() ); ?></h1></header>
	<div class="entry-content prose">
		<?php
		if ( $legal ) { get_template_part( 'template-parts/legal/' . $legal ); } else { the_content(); } // Core content filters render trusted blocks and permitted post HTML.
		wp_link_pages( array( 'before' => '<nav class="page-links" aria-label="' . esc_attr__( 'Article pages', 'cyberdat' ) . '">', 'after' => '</nav>' ) );
		?>
	</div>
</article>
