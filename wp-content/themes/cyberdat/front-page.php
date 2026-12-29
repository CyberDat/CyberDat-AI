<?php
/** Preview-only homepage: explicit isolated contexts; production falls back to index. */
defined( 'ABSPATH' ) || exit;
if ( ! cyberdat_home_preview_allowed() ) {
    require __DIR__ . '/index.php';
    return;
}
get_header();
$featured = cyberdat_featured_story();
$skip     = array( $featured ? $featured->ID : 0 );
get_template_part( 'template-parts/home/hero', null, array( 'story' => $featured ) );
get_template_part( 'template-parts/home/exposure' );
get_template_part( 'template-parts/home/activity' );
get_template_part( 'template-parts/home/briefing', null, array( 'exclude' => $skip ) );
get_template_part( 'template-parts/home/ai-security', null, array( 'exclude' => $skip ) );
get_template_part( 'template-parts/home/tools' );
get_template_part( 'template-parts/home/method' );
get_template_part( 'template-parts/home/reading', null, array( 'exclude' => $skip ) );
get_footer();
