<?php
/** Contents of an ordinary article and the teaser text of a stored C2 article; WordPress functions are test doubles. */
define( 'ABSPATH', '/unit-test/' );
function wp_strip_all_tags( $s ) { return trim( strip_tags( $s ) ); }
function sanitize_title( $s ) { return trim( preg_replace( '/[^a-z0-9]+/', '-', strtolower( $s ) ), '-' ); }
function esc_attr( $s ) { return htmlspecialchars( $s, ENT_QUOTES ); }
function strip_shortcodes( $s ) { return $s; }
function excerpt_remove_blocks( $s ) { return $s; }
require __DIR__ . '/../wp-content/themes/cyberdat/inc/article.php';
require __DIR__ . '/../wp-content/themes/cyberdat/inc/components.php';
$n = 0;
function same( $name, $got, $want ) { global $n; if ( $got !== $want ) { fwrite( STDERR, "FAIL: $name\n" . var_export( $got, true ) . "\n" ); exit( 1 ); } $n++; }

list( $html, $list ) = cyberdat_article_contents( '<h2 class="a">What &amp; why</h2><p id="next">x</p><h2>Next</h2><h2 id="own">Own <em>id</em></h2><h2>Next</h2><h2> </h2><h3>Not listed</h3>' );
same( 'texts and ids', $list, array( 'what-why' => 'What & why', 'next-2' => 'Next', 'own' => 'Own id', 'next-3' => 'Next' ) );
same( 'attributes stay', str_contains( $html, '<h2 id="what-why" class="a">What &amp; why</h2>' ) && str_contains( $html, '<h2 id="own">Own <em>id</em></h2>' ) && str_contains( $html, '<h2> </h2><h3>Not listed</h3>' ), true );
preg_match_all( '/ id="([^"]+)"/', $html, $ids );
same( 'every id once', count( $ids[1] ), count( array_unique( $ids[1] ) ) );
same( 'one heading is no list', cyberdat_article_contents( '<h2>Only</h2>' )[1], array() );
same( 'text without headings is untouched', cyberdat_article_contents( '<p>a</p>' ), array( '<p>a</p>', array() ) );
$c2 = '<article class="cdca-article"><header><span>Known exploited</span><p>AI-assisted draft — not reviewed</p></header><div class="cdca-article-grid"><div class="cdca-article-main"><section><h2>What it is</h2><div class="cdca-story-paragraph">First part.<sup class="cdca-article-citation"><a href="#s">[1]</a></sup></div><div>Second &amp; part.</div></section><section class="cdca-article-unknowns"><h2>What</h2><div>Unknown.</div></section><section class="cdca-article-sources"><ol><li>Source</li></ol></section></div><aside>CVE</aside></div></article>';
same( 'C2 article: running text only', cyberdat_story_text( (object) array( 'post_content' => $c2 ) ), 'First part. Second & part.' );
$page = '<article class="cdca-article"><div class="cdca-article-grid"><div class="cdca-article-main"><section class="cdca-article-tldr"><h2>In 30 seconds</h2><ul><li>It skips a check.</li><li>Update to 2.</li></ul></section><section><h2>How the attack works</h2><ol class="cdca-article-steps"><li><span class="cdca-article-step-label">Step 1</span><h3>Title</h3><p>It asks.</p></li></ol></section><section><h2>Who is affected</h2><table><tr><td>1.0</td></tr></table></section><section class="cdca-article-sources">S</section></div></div></article>';
same( 'C2 article with cards: no labels, no versions', cyberdat_story_text( (object) array( 'post_content' => $page ) ), 'It skips a check. Update to 2. It asks.' );
same( 'ordinary article', cyberdat_story_text( (object) array( 'post_content' => '<p>One.</p><h2>Head</h2><p>Two.</p>' ) ), 'One. Two.' );
echo "PASS: $n checks of the article contents and teaser text\n";
