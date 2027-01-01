<?php
/** An article in the browser's translator: the page is open, a sentence carries no mark, only commands and cells with a name, a version or a number are closed. No WordPress. */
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
// Sentences, headlines and sub-headlines carry no mark at all: neither at names, nor at versions, nor at a CVE.
$page = '<article id="a" class="cdca-article cdca-story" translate="no"><p class="cdca-article-review">CyberDat Editorial · Reviewed by a human editor · 31 Dec 2026</p><h2>Release 6.9.2 and 6.10.1 fix it</h2><figure><img alt=""><figcaption>Illustration: AI-generated</figcaption></figure>'
	. '<p>Portal Server 7.2 has <a href="/CVE-2026-12345/">CVE-2026-12345</a>. Run <code>apt install x 1.2.3</code> now.</p><pre><code>systemctl restart x</code></pre>'
	. '<dl><dt>CVE</dt><dd>CVE-2026-12345</dd><dt>Weakness</dt><dd>CWE-287 (Improper Authentication)</dd><dt>Product</dt><dd>Portal Server</dd><dt>Fixed in</dt><dd>7.2</dd><dt>Severity</dt><dd>Critical</dd></dl>'
	. '<table><tr><td class="cdca-article-component">Quill 7.x</td><td class="cdca-article-vulnerable">before 7.2</td><td class="cdca-article-fixed">No fix named</td></tr></table></article>';
$out  = cyberdat_readers_article( $page );
$same( 1, preg_match( '~^<article id="a" class="cdca-article cdca-story">~', $out ), 'the page is open' );
$same( true, str_contains( $out, '<h2>Release 6.9.2 and 6.10.1 fix it</h2>' ), 'a sub-headline has no mark' );
$same( true, str_contains( $out, '<p>Portal Server 7.2 has <a href="/CVE-2026-12345/">CVE-2026-12345</a>. Run <code translate="no">apt install x 1.2.3</code>&nbsp;now.</p>' ), 'a sentence: only the command is closed, and its space stays' );
$same( true, str_contains( $out, '<pre translate="no"><code translate="no">systemctl restart x</code></pre>' ), 'commands' );
$same( true, str_contains( $out, '<dt>CVE</dt><dd translate="no">CVE-2026-12345</dd><dt>Weakness</dt><dd translate="no">CWE-287 (Improper Authentication)</dd><dt>Product</dt><dd translate="no">Portal Server</dd><dt>Fixed in</dt><dd translate="no">7.2</dd><dt>Severity</dt><dd>Critical</dd>' ), 'cells of the side card' );
$same( true, str_contains( $out, '<td class="cdca-article-component" translate="no">Quill 7.x</td><td class="cdca-article-vulnerable" translate="no">before 7.2</td><td class="cdca-article-fixed">No fix named</td>' ), 'cells of the table: words without a version stay open' );
$same( $out, cyberdat_readers_article( $out ), 'twice is the same as once' );
$plain = static fn( $s ) => str_replace( "\u{a0}", ' ', html_entity_decode( strip_tags( $s ) ) );
$same( str_replace( 'CyberDat Editorial · Reviewed', 'CyberDat Editorial · Written with AI · Reviewed', $plain( $page ) ), $plain( $out ), 'the line says who wrote it; not one other letter of the page changed' );
$same( '', cyberdat_readers_article( '' ), 'nothing stays nothing' );
$show = $GLOBALS['filters']['the_content'];
$same( true, str_contains( $show( $page ), 'CyberDat Editorial · Written with AI · Reviewed by a human editor · AI illustration · 31 Dec 2026' ) && ! str_contains( $show( $page ), 'figcaption' ), 'a stored page of an old article: the words move into the grey line' );
$same( 1, substr_count( $show( $show( $page ) ), 'AI illustration' ), 'only once' );
$same( 1, substr_count( $show( $show( $page ) ), 'Written with AI' ), 'the new words only once' );
$draft = str_replace( 'Reviewed by a human editor', 'AI-assisted draft — not reviewed', $page );
$same( false, str_contains( $show( $draft ), 'Written with AI' ), 'a draft says what it said' );
$news = '<p class="ai-article__by">CyberDat Editorial · Reviewed by a human editor · 31 Dec 2026</p>';
$same( str_replace( '· Reviewed', '· Written with AI · Reviewed', $news ), cyberdat_written_with_ai( $news ), 'AI News' );
$same( '<p>Another post CVE-2026-12345</p>', $show( '<p>Another post CVE-2026-12345</p>' ), 'other posts stay' );
$GLOBALS['feed'] = true;
$same( false, str_contains( $show( $page ), 'translate="no"' ), 'a feed is open and has no marks' );
$same( array( true, false, false ), array( cyberdat_is_ai_picture( 5 ), cyberdat_is_ai_picture( 6 ), (bool) cyberdat_is_ai_picture( 0 ) ), 'a picture of the image model' );
echo "PASS theme-translate: $n checks\n";
