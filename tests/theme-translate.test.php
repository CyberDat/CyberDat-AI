<?php
/** An article in the browser's translator: the page is open, a sentence stays whole, names, versions, CVE and commands stay as they are. No WordPress. */
define( 'ABSPATH', __DIR__ );
$GLOBALS['feed'] = false; $GLOBALS['filters'] = array();
function add_filter( $name, $f ) { $GLOBALS['filters'][ $name ] = $f; }
function is_feed() { return $GLOBALS['feed']; }
function is_admin() { return false; }
function esc_html( $s ) { return htmlspecialchars( (string) $s, ENT_QUOTES, 'UTF-8' ); }
function wp_strip_all_tags( $s ) { return trim( strip_tags( $s ) ); }
function wp_get_attachment_caption( $id ) { return array( 5 => 'Illustration: AI-generated', 6 => 'A photo' )[ $id ] ?? ''; }
require __DIR__ . '/../wp-content/themes/cyberdat/inc/translate.php';
$n    = 0;
$same = static function ( $want, $got, $label ) use ( &$n ) { ++$n; if ( $want !== $got ) { fwrite( STDERR, "FAIL $label\nwant " . var_export( $want, true ) . "\ngot  " . var_export( $got, true ) . "\n" ); exit( 1 ); } };
/** [x] stands for a kept x. */
$k    = static fn( $s ) => preg_replace( '~\[([^\]]*)\]~', '<code class="cd-name" translate="no">$1</code>', $s );
foreach ( array(
	'At risk are old [Xen Orchestra ]releases. [CISA ]confirms attacks on [CVE-2026-12345]. Read on.' => array( 'Xen Orchestra', 'CISA' ), // the space stands inside, or the translator loses it
	'Releases [6.9.2 ]and [7.6.x ]fix it, [v10.0.1-rc2], too.' => array(), 'It is [CWE-287].' => array(),
	'All before[ 6.9.2]' => array(), 'Source:[ Vates]' => array( 'Vates' ), '[Vates]' => array( 'Vates' ),
	'It costs 2.5 million and grew 3.5% in 2026.' => array(), 'Open the port 443 of the CyberDatabase.' => array( 'CyberData' ),
	'The [A&amp;B Gate ]of [Larch 3 ]and [Larch].' => array( 'A&B Gate', 'Larch 3', 'Larch' ),
) as $want => $names ) { $same( $k( $want ), cyberdat_keep( str_replace( array( '[', ']' ), '', $want ), $names ), $want ); }
$same( '<a href="/CVE-2026-12345/">' . $k( '[CVE-2026-12345]' ) . '</a>', cyberdat_keep( '<a href="/CVE-2026-12345/">CVE-2026-12345</a>' ), 'an address is not text' );
$same( '<p>Run <code translate="no">apt install x 1.2.3</code>&nbsp;now.</p><pre translate="no"><code>CVE-2026-1234</code></pre>', cyberdat_keep( '<p>Run <code>apt install x 1.2.3</code> now.</p><pre><code>CVE-2026-1234</code></pre>' ), 'commands' );
$same( '<h1>A flaw in <code class="cd-name cd-product" translate="no">Quill </code>core</h1>', cyberdat_keep( '<h1>A flaw in <span class="cd-product">Quill</span> core</h1>', array( 'Quill' ) ), 'the yellow product of the headline' );
$same( '<h1>A flaw in<code class="cd-name cd-product" translate="no"> Quill</code></h1>', cyberdat_keep( '<h1>A flaw in <span class="cd-product">Quill</span></h1>' ), 'the product at the end of the headline' );
$page = '<article id="a" class="cdca-article cdca-story" translate="no"><p class="cdca-article-review">CyberDat Editorial · Reviewed by a human editor · 31 Dec 2026</p><figure><img alt=""><figcaption>Illustration: AI-generated</figcaption></figure><dl><dt>Product</dt><dd>Portal Server (PS), Gate 7</dd></dl><p>Portal Server and Gate 7.2 and Gate and PS.</p><table><tr><td class="cdca-article-component">Quill 7.x</td></tr></table><p>Quill.</p></article>';
$out  = cyberdat_readers_article( $page, array( 'Vates' ) );
$same( 1, preg_match( '~^<article id="a" class="cdca-article cdca-story">~', $out ), 'the page is open' );
$same( true, str_contains( $out, $k( '<p>[Portal Server ]and [Gate ][7.2 ]and [Gate ]and [PS].</p>' ) ), 'names of the facts, with their short forms' );
$same( true, str_contains( $out, $k( '<p>[Quill].</p>' ) ), 'names of the table' );
$same( html_entity_decode( strip_tags( $page ) ), html_entity_decode( strip_tags( $out ) ), 'not one letter of the page changed' );
$same( '', cyberdat_readers_article( '' ), 'nothing stays nothing' );
$show = $GLOBALS['filters']['the_content'];
$same( true, str_contains( $show( $page ), 'Reviewed by a human editor · AI illustration · 31 Dec 2026' ) && ! str_contains( $show( $page ), 'figcaption' ), 'a stored page of an old article: the words move into the grey line' );
$same( 1, substr_count( $show( $show( $page ) ), 'AI illustration' ), 'only once' );
$same( '<p>Another post CVE-2026-12345</p>', $show( '<p>Another post CVE-2026-12345</p>' ), 'other posts stay' );
$GLOBALS['feed'] = true;
$same( false, str_contains( $show( $page ), 'cd-name' ) || str_contains( $show( $page ), 'translate="no"' ), 'a feed is open and has no marks' );
$same( array( true, false, false ), array( cyberdat_is_ai_picture( 5 ), cyberdat_is_ai_picture( 6 ), (bool) cyberdat_is_ai_picture( 0 ) ), 'a picture of the image model' );
echo "PASS theme-translate: $n checks\n";
