<?php
/**
 * AI News pages. Content, topics and checks come from the plugin cyberdat-ai-news; without it nothing here is used.
 * Every block asks for its data first and is left out when there is none.
 */
defined( 'ABSPATH' ) || exit;

function cyberdat_ai_news_active() { return function_exists( 'cdan_item' ); }
function cyberdat_is_ai_news() { return cyberdat_ai_news_active() && ( is_post_type_archive( 'ai_news' ) || is_tax( 'ai_topic' ) || is_singular( 'ai_news' ) ); }

function cyberdat_ai_news_part( $name, $args = array() ) { get_template_part( 'template-parts/ai-news/' . $name, null, $args ); }

function cyberdat_ai_news_assets() {
	if ( ! cyberdat_is_ai_news() ) { return; }
	cyberdat_design_style( 'cyberdat-ai-news', '/assets/css/ai-news.css', array( 'cyberdat-design' ) );
	if ( is_singular( 'ai_news' ) ) { cyberdat_design_script( 'cyberdat-share', '/assets/js/share.js' ); }
}
add_action( 'wp_enqueue_scripts', 'cyberdat_ai_news_assets', 31 );
add_filter( 'body_class', static function ( $classes ) { if ( cyberdat_is_ai_news() ) { $classes[] = 'ai-news'; } return $classes; } );

/** Address of the section when it has a published story, else ''. */
function cyberdat_ai_news_url() {
	return cyberdat_ai_news_active() && cdan_lead() ? (string) get_post_type_archive_link( 'ai_news' ) : '';
}

/** Menu item after News, without a database change and only while the section has stories. */
function cyberdat_ai_news_menu_item( $items, $args ) {
	$url = 'primary' === ( $args->theme_location ?? '' ) ? cyberdat_ai_news_url() : '';
	if ( ! $url || str_contains( $items, wp_parse_url( $url, PHP_URL_PATH ) . '"' ) ) { return $items; }
	$item  = '<li class="menu-item cyberdat-ai-news-menu-item"><a href="' . esc_url( $url ) . '">' . esc_html__( 'AI News', 'cyberdat' ) . '</a></li>';
	$after = preg_match( '~<li\b[^>]*>\s*<a\b[^>]*href="[^"]*/news/"[^>]*>.*?</a>\s*</li>~s', $items, $news, PREG_OFFSET_CAPTURE ) ? $news[0][1] + strlen( $news[0][0] ) : strlen( $items );
	return substr( $items, 0, $after ) . $item . substr( $items, $after );
}
add_filter( 'wp_nav_menu_items', 'cyberdat_ai_news_menu_item', 11, 2 );

/** Time of day for today, the date for anything older. */
function cyberdat_ai_news_time( $post ) {
	return get_the_date( 'Y-m-d', $post ) === wp_date( 'Y-m-d' ) ? get_the_date( 'H:i', $post ) : get_the_date( 'M j', $post );
}
function cyberdat_ai_news_time_tag( $post, $text = '' ) {
	return '<time datetime="' . esc_attr( get_the_date( DATE_W3C, $post ) ) . '">' . esc_html( $text ?: cyberdat_ai_news_time( $post ) ) . '</time>';
}
/** A YYYY-MM-DD fact as a readable date; other text stays as it is. */
function cyberdat_ai_news_fact( $value ) {
	return cdan_date( $value ) ? wp_date( 'M j, Y', strtotime( $value . ' 12:00 UTC' ) ) : $value;
}
/** true, false or null for "Runs locally": only what the fact itself starts with. */
function cyberdat_ai_news_local( $value ) {
	return preg_match( '/^(yes|no)\b/i', $value, $m ) ? 'yes' === strtolower( $m[1] ) : null;
}
/** Up to three short facts for the lead. The name of the thing is in the headline already. */
function cyberdat_ai_news_highlights( $item ) {
	$out = array();
	foreach ( $item['key_facts'] as $field => $value ) {
		$value = cyberdat_ai_news_fact( $value );
		if ( in_array( $field, array( 'Model', 'Product', 'Maker', 'Law', 'Body', 'Runs locally' ), true ) || mb_strlen( $value ) > 40 ) { continue; }
		$out[ $field ] = $value;
	}
	return array_slice( $out, 0, 3, true );
}
function cyberdat_ai_news_sources_label( $item ) {
	$n = count( $item['sources'] );
	return sprintf( /* translators: %d: number of sources. */ _n( '%d source', '%d sources', $n, 'cyberdat' ), $n );
}

/** Address the newsletter form posts to, or ''. Empty until a real mailing exists; nothing is shown before that. */
function cyberdat_ai_news_newsletter_url() {
	$url = apply_filters( 'cyberdat_ai_news_newsletter_url', '' );
	return is_string( $url ) && 'https' === wp_parse_url( $url, PHP_URL_SCHEME ) ? $url : '';
}
