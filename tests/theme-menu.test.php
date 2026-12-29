<?php
/** wp eval-file: on Home only Home is marked in the menu, also when its links are written as ?page_id=N. Runs in the local stand, changes nothing. */
defined( 'ABSPATH' ) || exit;
$n    = 0;
$same = static function ( $want, $got, $label ) use ( &$n ) { ++$n; if ( $want !== $got ) { echo "FAIL $label: want " . wp_json_encode( $want ) . ', got ' . wp_json_encode( $got ) . "\n"; exit( 1 ); } };
$front = (int) get_option( 'page_on_front' );
$tools = get_page_by_path( 'tools' )->ID;
$intel = get_page_by_path( 'threat-intelligence' )->ID;
$news  = get_term_by( 'slug', 'news', 'editorial_format' );
$menus = array(
	'?page_id' => array( 'Home' => home_url( $front ? "/?page_id=$front" : '/' ), 'News' => get_term_link( $news ), 'Tools' => home_url( "/?page_id=$tools" ), 'Threat' => home_url( "/?page_id=$intel" ), 'List' => home_url( '/?editorial_format=guides' ), 'Mark' => home_url( '/#am-i-affected' ) ),
	'paths'    => array( 'Home' => home_url( '/' ), 'News' => get_term_link( $news ), 'Tools' => get_permalink( $tools ), 'Threat' => get_permalink( $intel ), 'List' => home_url( '/guides/' ), 'Mark' => home_url( '/#am-i-affected' ) ),
);
$marked = static function ( $menu ) {
	$html = '<ul>';
	foreach ( $menu as $label => $url ) { $html .= '<li><a href="' . esc_url( $url ) . '" aria-current="page">' . $label . '</a></li>'; }
	preg_match_all( '~aria-current="(\w+)"[^>]*>(\w+)<~', cyberdat_mark_current( $html . '</ul>' ), $m );
	return array_combine( $m[2], $m[1] );
};
foreach ( array( '/' => array( 'Home' => 'page' ), '/tools/' => array( 'Tools' => 'page' ), '/threat-intelligence/' => array( 'Threat' => 'page' ), '/news/' => array( 'News' => 'page' ), '/?s=router' => array() ) as $path => $want ) {
	$_SERVER['REQUEST_URI'] = $path;
	$GLOBALS['wp_the_query'] = $GLOBALS['wp_query'] = new WP_Query();
	parse_str( (string) wp_parse_url( $path, PHP_URL_QUERY ), $_GET );
	$GLOBALS['wp']->main();
	foreach ( $menus as $name => $menu ) { $same( $want, $marked( $menu ), "$path with $name" ); }
	$_GET = array();
}
echo "PASS theme-menu: $n checks\n";
