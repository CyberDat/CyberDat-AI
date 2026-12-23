<?php
/** Newest model releases as a table. A column no release has a value for is left out. */
defined( 'ABSPATH' ) || exit;
$rows    = cdan_radar();
if ( ! $rows ) { return; }
$columns = array_filter( array( 'Maker', 'Size', 'Context', 'License', 'Runs locally', 'Released' ), static function ( $field ) use ( $rows ) {
	foreach ( $rows as $row ) { if ( isset( $row['facts'][ $field ] ) ) { return true; } }
	return false;
} );
?>
<section class="ai-block" aria-labelledby="ai-radar">
	<div class="cd-section-head"><h2 id="ai-radar"><?php esc_html_e( 'Release radar', 'cyberdat' ); ?></h2><p class="cd-meta"><?php esc_html_e( 'Newest model releases. Can you run them yourself?', 'cyberdat' ); ?></p></div>
	<div class="ai-radar"><table role="table">
		<thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col"><?php esc_html_e( 'Model', 'cyberdat' ); ?></th><?php foreach ( $columns as $field ) : ?><th role="columnheader" scope="col"><?php echo esc_html( $field ); ?></th><?php endforeach; ?></tr></thead>
		<tbody role="rowgroup"><?php foreach ( $rows as $row ) : ?>
			<tr role="row"><th role="rowheader" scope="row"><a href="<?php echo esc_url( get_permalink( $row['post'] ) ); ?>"><?php echo esc_html( $row['facts']['Model'] ); ?></a></th>
			<?php foreach ( $columns as $field ) : $value = $row['facts'][ $field ] ?? ''; $local = 'Runs locally' === $field ? cyberdat_ai_news_local( $value ) : null; ?><td role="cell" data-label="<?php echo esc_attr( $field ); ?>"<?php echo null === $local ? '' : ' class="' . ( $local ? 'is-local' : 'is-remote' ) . '"'; ?>><?php echo '' === $value ? '<span aria-hidden="true">–</span><span class="screen-reader-text">' . esc_html__( 'not stated', 'cyberdat' ) . '</span>' : esc_html( cyberdat_ai_news_fact( $value ) ); ?></td><?php endforeach; ?></tr>
		<?php endforeach; ?></tbody>
	</table></div>
</section>
