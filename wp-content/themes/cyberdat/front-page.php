<?php
/** Preview-only homepage: explicit isolated contexts; production falls back to index. */
defined( 'ABSPATH' ) || exit;
if ( ! cyberdat_home_preview_allowed() ) {
    require __DIR__ . '/index.php';
    return;
}
get_header();
cyberdat_section_hero();
$featured = cyberdat_featured_story();
// Every story stands once: each block leaves out what is above it.
$briefing = cyberdat_news_posts( '', 5, array( $featured->ID ?? 0 ) );
$above    = array_merge( array( $featured->ID ?? 0 ), wp_list_pluck( $briefing, 'ID' ) );
$ai       = cyberdat_news_posts( 'ai', 5, $above );
$above    = array_merge( $above, wp_list_pluck( $ai, 'ID' ) );
get_template_part( 'template-parts/home/hero', null, array( 'story' => $featured ) );
get_template_part( 'template-parts/home/exposure' );
get_template_part( 'template-parts/home/activity' );
get_template_part( 'template-parts/home/briefing', null, array( 'stories' => $briefing, 'lead' => (bool) $featured ) );
get_template_part( 'template-parts/home/ai-news', null, array( 'stories' => $ai ) );
get_template_part( 'template-parts/home/tools' );
get_template_part( 'template-parts/home/method' );
get_template_part( 'template-parts/home/reading', null, array( 'exclude' => $above ) );
get_footer();
