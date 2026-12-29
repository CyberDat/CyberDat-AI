<?php
/** The story document of the plugin cyberdat-ai-news: pure functions, no WordPress. */
define( 'ABSPATH', '/unit-test/' );
require __DIR__ . '/../wp-content/plugins/cyberdat-ai-news/includes/document.php';
$n = 0;
function same( $name, $got, $want ) { global $n; if ( $got !== $want ) { fwrite( STDERR, "FAIL: $name\n" . var_export( $got, true ) . "\n" ); exit( 1 ); } $n++; }
$source = array( 'title' => 'T', 'publisher' => 'P', 'url' => 'https://example.com/a?b=1', 'published' => '2026-02-29', 'role' => 'invented' );
$doc    = cdan_clean( array( 'type' => 'pricing', 'format' => 'other', 'short_version' => array( ' a  b ', '', "c\nd", array( 'x' ), 'e' ), 'sections' => array( 'what_is_new' => array( 'N' ), 'why_it_matters' => array( 'W' ), 'unknowns' => array( 'U' ), 'how_to_try' => array( 'foreign' ) ), 'key_facts' => array( 'New price' => ' 2 ', 'Model' => 'foreign' ), 'sources' => array( $source ), 'extra' => 1 ) );
same( 'lines are trimmed, empty and nested ones dropped', $doc['short_version'], array( 'a b', 'c d', 'e' ) );
same( 'only the sections of the type', array_keys( $doc['sections'] ), array( 'what_is_new', 'why_it_matters', 'unknowns' ) );
same( 'only the facts of the type', $doc['key_facts'], array( 'New price' => '2' ) );
same( 'an impossible date and an unknown role are dropped', array( $doc['sources'][0]['published'], $doc['sources'][0]['role'] ), array( '', '' ) );
same( 'cleaning twice changes nothing', cdan_clean( $doc ), $doc );
same( 'complete', cdan_problems( $doc, 'Title', 'Dek' ), array() );
same( 'headline and dek are needed', count( cdan_problems( $doc, ' ', '' ) ), 2 );
foreach ( array( 'http://example.com/', 'javascript:alert(1)', '//example.com/', 'https://user@example.com/', 'https://example.com/"><b>', 'https://' ) as $url ) { same( 'refused address ' . $url, cdan_clean( array( 'sources' => array( array( 'url' => $url ) + $source ) ) )['sources'], array() ); }
same( 'nothing from nothing', count( cdan_problems( cdan_clean( null ), '', '' ) ) > 5, true );
same( 'a card needs no sections', cdan_problems( cdan_clean( array( 'format' => 'card', 'sections' => array() ) + $doc ), 'T', 'D' ), array() );
$rows = array( array( 'label' => 'A', 'value' => '1', 'amount' => '1' ), array( 'label' => 'B', 'value' => '2', 'amount' => 2 ) );
same( 'one bar is no chart', cdan_clean( array( 'numbers' => array( 'rows' => array( $rows[0], array( 'label' => 'B', 'value' => '2', 'amount' => 'x' ) ) ) ) )['numbers'], array() );
same( 'a chart names its data', cdan_problems( cdan_clean( array( 'numbers' => array( 'rows' => $rows ) ) + $doc ), 'T', 'D' ), array( 'The chart must say whose data it shows.' ) );
$print = cdan_fingerprint( $doc, 'T', 'D' );
same( 'the fingerprint follows the text', array( cdan_fingerprint( $doc, 'T', 'D' ) === $print, cdan_fingerprint( $doc, 'T2', 'D' ) === $print, cdan_fingerprint( array( 'commands' => 'x' ) + $doc, 'T', 'D' ) === $print ), array( true, false, false ) );
same( 'without an explained term nothing changes, the key is not even there', array( isset( $doc['term'] ), cdan_clean( array( 'term' => array( 'name' => ' ', 'text' => array() ) ) + $doc ) === $doc ), array( false, true ) );
$with = cdan_clean( array( 'term' => array( 'name' => ' Mixture of  experts', 'text' => "A model of parts.\nSome work." ) ) + $doc );
same( 'an explained term', $with['term'], array( 'name' => 'Mixture of experts', 'text' => 'A model of parts. Some work.' ) );
same( 'the other fields stay', array_diff_key( $with, array( 'term' => 1 ) ), $doc );
same( 'complete with a term', cdan_problems( $with, 'T', 'D' ), array() );
same( 'the term is part of the text a review counts for', cdan_fingerprint( $with, 'T', 'D' ) === $print, false );
same( 'a term needs both parts', count( cdan_problems( cdan_clean( array( 'term' => array( 'name' => 'X' ) ) + $doc ), 'T', 'D' ) ), 1 );
same( 'a long explanation', count( cdan_problems( cdan_clean( array( 'term' => array( 'name' => 'X', 'text' => str_repeat( 'word ', 80 ) ) ) + $doc ), 'T', 'D' ) ), 1 );
same( 'the HTML copy has the term', str_contains( cdan_html( $with ), '<h2>Mixture of experts</h2><p>A model of parts. Some work.</p>' ), true );
$html = cdan_html( cdan_clean( array( 'short_version' => array( '<img src=x onerror=alert(1)>', '[gallery]', '<5 ms' ) ) + $doc ) );
same( 'the HTML copy is inert', array( str_contains( $html, '<img' ), str_contains( $html, '[' ), str_contains( $html, '&lt;5 ms' ) ), array( false, false, true ) );
echo "PASS: $n checks of the AI News document\n";
