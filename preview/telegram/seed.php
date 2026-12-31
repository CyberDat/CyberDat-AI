<?php
/** Three drafts for the pretend Telegram: two with a translation, one without. Everything synthetic. In the web container, as www-data. */
if ( PHP_SAPI !== 'cli' ) { exit; }
$stand_first = true; if ( is_file( '/tmp/telegram-drafts.php' ) ) { require '/tmp/telegram-drafts.php'; } else { require dirname( __DIR__ ) . '/queue/seed-one-button.php'; }
if ( isset( $stand_drafts ) && ! isset( $images ) ) { require dirname( __DIR__ ) . '/queue/seed.php'; }
CDCA_TG_Store::install( 1 ); update_option( CDCA_TG_Store::SINCE, 0, false ); update_option( CDCA_TG_Store::ENABLED, 1, false ); update_option( 'cdca_publication_enabled', 1, false );
$t = new CDCA_TG_Store( new CDCA_Store() ); $n = 0;
foreach ( $t->rows( "SELECT id FROM {$t->s->p}jobs WHERE status IN ('draft_ready','in_review') ORDER BY id" ) as $row ) {
	$v = $t->version( (int) $row['id'] ); $a = $v ? $t->article( $v ) : null; if ( ! $a || ! $a['texts'] || ( ! isset( $stand_ru ) && ++$n === 3 ) ) { continue; }
	$ru = isset( $stand_ru ) ? $stand_ru( (int) $row['id'], $a ) : array_map( static fn( $x ) => 'Перевод: ' . $x, array_column( $a['texts'], 'text', 'id' ) );
	if ( $ru ) { echo $row['id'] . ' ' . ( $t->keep( (int) $row['id'], (int) $v['version'], $a['hash'], 'stand', $ru ) ? 'translated' : 'not kept' ) . "\n"; }
}
