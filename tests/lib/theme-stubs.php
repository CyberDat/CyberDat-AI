<?php
/** The few WordPress functions the theme parts of the offline tests need and a test has not defined itself. */
foreach ( array(
	'add_action' => '...$a', 'add_filter' => '...$a', '__' => '$s,$d=""|return $s;', 'esc_html' => '$s|return htmlspecialchars((string)$s,ENT_QUOTES,"UTF-8");', 'esc_attr' => '$s|return esc_html($s);', 'esc_url' => '$s|return esc_html($s);',
	'esc_html__' => '$s,$d=""|return esc_html($s);', 'esc_attr__' => '$s,$d=""|return esc_html($s);', 'esc_html_e' => '$s,$d=""|echo esc_html($s);', 'esc_attr_e' => '$s,$d=""|echo esc_html($s);',
	'number_format_i18n' => '$n,$p=0|return number_format((float)$n,$p);', 'home_url' => '$p=""|return "https://staging.cyberdat.eu/".ltrim($p,"/");', 'rest_url' => '$p=""|return "https://staging.cyberdat.eu/wp-json/".ltrim($p,"/");',
	'get_option' => '$n="",$d=""|return $d;', 'cyberdat_home_preview_allowed' => '|return true;', 'cdra_nvd_freshness_status' => '...$a|return "fresh";', 'cdra_source_response_at' => '$d,$s|return (int)($d["source_health"][$s]["last_success"]??0);', 'cdra_coverage_label' => '$d,$s|return "";', 'cdra_nvd_catchup_label' => '...$a|return "";',
	'register_rest_route' => '...$a',
	'cyberdat_kev_view' => '|return array();', 'cyberdat_stories' => '...$a|return array();', 'wp_check_invalid_utf8' => '$s,$strip=false|return mb_scrub($s);', 'wp_strip_all_tags' => '$s|return trim(strip_tags($s));',
) as $name => $body ) {
	if ( function_exists( $name ) ) { continue; }
	list( $arguments, $code ) = array_pad( explode( '|', $body, 2 ), 2, '' );
	eval( "function $name($arguments){ $code }" ); // Fixed text above.
}
foreach ( array( 'MINUTE_IN_SECONDS' => 60, 'HOUR_IN_SECONDS' => 3600, 'DAY_IN_SECONDS' => 86400, 'WEEK_IN_SECONDS' => 604800 ) as $name => $value ) { defined( $name ) || define( $name, $value ); }
if ( ! function_exists( 'cyberdat_cvss_link' ) ) { function cyberdat_cvss_link( $text, $vector ) { return esc_html( $text ); } } // Without a calculator page a score is plain text.
foreach ( array( 'cvss-lookup', 'home-signals', 'live-feed', 'records' ) as $file ) { require_once __DIR__ . '/../../wp-content/themes/cyberdat/inc/' . $file . '.php'; }
