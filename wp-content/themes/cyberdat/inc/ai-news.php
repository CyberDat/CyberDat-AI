<?php
/**
 * An AI News story (single-ai_news.php). Content, topics and checks come from the plugin cyberdat-ai-news; without it nothing
 * here is used. The list of the stories is the tab AI of News: inc/news.php.
 */
defined( 'ABSPATH' ) || exit;

function cyberdat_ai_news_active() { return function_exists( 'cdan_item' ); }
function cyberdat_is_ai_news() { return cyberdat_ai_news_active() && is_singular( 'ai_news' ); }

add_action( 'wp_enqueue_scripts', static function () {
	if ( cyberdat_is_ai_news() ) { cyberdat_design_style( 'cyberdat-ai-news', '/assets/css/ai-news.css', array( 'cyberdat-design' ) ); }
}, 31 );
add_filter( 'body_class', static function ( $classes ) { if ( cyberdat_is_ai_news() ) { $classes[] = 'ai-news'; } return $classes; } );

/** A YYYY-MM-DD fact as a readable date; other text stays as it is. */
function cyberdat_ai_news_fact( $value ) {
	return cdan_date( $value ) ? wp_date( 'j F Y', strtotime( $value . ' 12:00 UTC' ) ) : $value;
}

/** The facts of the side table, the date of the release last. */
function cyberdat_ai_news_facts( $item ) {
	$facts = $item['key_facts'];
	return array_diff_key( $facts, array( 'Released' => 1 ) ) + $facts;
}

/** The name of the product a story is about, '' for a law or a paper. */
function cyberdat_ai_news_product( $item ) {
	return $item['key_facts']['Model'] ?? $item['key_facts']['Product'] ?? '';
}

/** The headline of the article as HTML: the product marked, a word like "open-weights" kept on one line where there is room for it. */
function cyberdat_ai_news_headline( $item ) {
	$html = cyberdat_headline( html_entity_decode( get_the_title( $item['post'] ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ), cyberdat_ai_news_product( $item ) );
	return preg_replace( '~<[^>]+>(*SKIP)(*FAIL)|(?<![\p{L}\p{N}-])(?=[\p{L}\p{N}-]{3,24}(?![\p{L}\p{N}-]))[\p{L}\p{N}]+(?:-[\p{L}\p{N}]+)+~u', '<span class="ai-keep">$0</span>', $html ) ?? $html;
}
