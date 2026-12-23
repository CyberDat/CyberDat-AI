<?php
/** Bars of a story. $args: numbers. The value stands as text; the bar repeats it and is hidden from readers' tools. */
defined( 'ABSPATH' ) || exit;
$n = $args['numbers'] ?? array();
if ( ! $n ) { return; }
$full = 'percent' === $n['unit'] ? 100 : max( array_column( $n['rows'], 'amount' ) );
?>
<figure class="ai-numbers">
	<figcaption><?php echo esc_html( implode( ' · ', array_filter( array( $n['caption'], $n['by'] ) ) ) ); ?></figcaption>
	<dl><?php foreach ( $n['rows'] as $row ) : ?><div><dt><?php echo esc_html( $row['label'] ); ?></dt><dd><?php echo esc_html( $row['value'] ); ?></dd><i aria-hidden="true" style="--v:<?php echo esc_attr( $full > 0 ? round( min( 100, 100 * $row['amount'] / $full ), 1 ) : 0 ); ?>%"></i></div><?php endforeach; ?></dl>
</figure>
