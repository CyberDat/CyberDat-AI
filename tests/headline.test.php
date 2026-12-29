<?php
/** The product in a large headline: only the stored name of the product, or a part of it, and always escaped. No WordPress. */
define( 'ABSPATH', '/unit-test/' );
function esc_html( $s ) { return htmlspecialchars( (string) $s, ENT_QUOTES, 'UTF-8' ); }
function __( $s ) { return $s; }
function wp_strip_all_tags( $s ) { return trim( strip_tags( $s ) ); }
require __DIR__ . '/../wp-content/themes/cyberdat/inc/components.php';
$n = 0;
function same( $want, $got, $name ) { global $n; if ( $want !== $got ) { fwrite( STDERR, "FAIL: $name\n" . var_export( $got, true ) . "\n" ); exit( 1 ); } $n++; }
// Every headline, its stored product, and the marked words ('' = the headline stays white).
foreach ( array(
	array( 'Example releases Aster open-weights model', 'Aster', 'Aster' ),
	array( 'Vendor Mail Gateway left a spare key', 'Mail Gateway (VMG)', 'Mail Gateway' ),
	array( 'Attackers run root code in Vendor VMG', 'Mail Gateway (VMG)', 'VMG' ),
	array( 'Vendor will change Nimbus 4 prices on January 12', 'Nimbus 4 models (Nimbus API)', 'Nimbus 4' ),
	array( 'Attackers use Portal for remote code', 'Portal Server', 'Portal' ),
	array( 'Flaw in Quill could let strangers run code', 'Quill core', 'Quill' ),
	array( 'Requests forged in Vendor SM1000 appliances', 'SM1000 Appliances', 'SM1000 appliances' ),
	array( 'A flaw in Acme routers', 'Acme Border Router', '' ),
	array( 'A flaw found at dawn', 'Dawn', '' ),
	array( 'Vendor Word opens a door', 'Office', '' ),
	array( 'Nimbus 45 is out', 'Nimbus 4', '' ),
	array( 'SubNimbus is out', 'Nimbus', '' ),
	array( 'Parliament approves an act', '', '' ),
	array( 'Version 4 is out', '4', '' ),
	array( 'C++ Studio 2.0 (beta) is out', 'C++ Studio 2.0', 'C++ Studio 2.0' ),
) as list( $title, $product, $marked ) ) {
	$html = cyberdat_headline( $title, $product );
	same( $title, html_entity_decode( strip_tags( $html ), ENT_QUOTES, 'UTF-8' ), 'the words of the headline stay: ' . $title );
	same( $marked, preg_match( '~<span class="cd-product">(.*?)</span>~', $html, $m ) ? $m[1] : '', $title );
}
same( '&lt;b&gt;<span class="cd-product">A&amp;B Suite</span>&quot;', cyberdat_headline( '<b>A&B Suite"', 'A&B Suite' ), 'escaped' );
$html = '<article><h1>Flaw in A&amp;B Suite</h1><h2>A&amp;B Suite</h2><dl><div><dt>Product</dt><dd class="cdca-article-fact-product">A&amp;B Suite</dd></div></dl></article>';
same( 'A&B Suite', cyberdat_story_product( $html ), 'the fact' );
same( str_replace( 'in A&amp;B Suite</h1>', 'in <span class="cd-product">A&amp;B Suite</span></h1>', $html ), cyberdat_mark_headline( $html ), 'only the headline of the article' );
$plain = '<h1>Nothing named</h1><p>Text</p>';
same( $plain, cyberdat_mark_headline( $plain ), 'an article without a product' );
$marked = str_replace( '<h1>Flaw', '<h1>A <em>flaw</em>', $html );
same( $marked, cyberdat_mark_headline( $marked ), 'a headline with markup of its own is left alone' );
echo "PASS: $n checks of the headline\n";
