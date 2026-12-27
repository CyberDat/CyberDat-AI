<?php
/** Fourteen days of catalogue activity beside Threat Pulse, which keeps its own live refresh. */
defined( 'ABSPATH' ) || exit;
$days = cyberdat_home_timeline();
$max  = $days ? max( 1, ...array_values( array_column( $days, 'nvd' ) ) ) : 1;
$drill = $days ? cyberdat_records_model() : null;
?>
<div class="home-activity">
	<section class="cd-panel home-timeline" aria-labelledby="timeline-heading">
		<?php cyberdat_section_head( __( 'Last 14 days', 'cyberdat' ), 'timeline-heading' ); ?>
		<?php if ( $days ) : $dates = array_keys( $days ); $format = static function ( $date ) { return gmdate( 'M j', strtotime( $date . ' UTC' ) ); }; ?>
			<div class="cd-bars" role="<?php echo $drill ? 'group' : 'img'; ?>" aria-labelledby="timeline-heading" aria-describedby="timeline-summary"<?php echo cyberdat_records_attributes( $drill ); // Escaped there. ?>><?php
			foreach ( $days as $date => $day ) :
				$tip = $format( $date ) . ': ' . $day['nvd'] . ' CVEs, ' . $day['kev'] . ' KEV';
				$bar = '<i class="' . ( $day['kev'] ? 'has-kev' : '' ) . '" style="--v:' . esc_attr( round( 100 * $day['nvd'] / $max, 1 ) ) . '%"></i>';
				// The whole height of the chart is the button of the day; days with KEV entries open with them.
				if ( $drill && $day['nvd'] + $day['kev'] ) :
					?><button type="button" class="cd-bars__day" title="<?php echo esc_attr( $tip ); ?>" aria-label="<?php echo esc_attr( $tip ); ?>" aria-haspopup="dialog" data-drill-group="day" data-drill-value="<?php echo $day['kev'] ? 'kev' : 'nvd'; ?>" data-drill-days="30" data-drill-date="<?php echo esc_attr( $date ); ?>" data-drill-kev="<?php echo (int) $day['kev']; ?>" data-drill-nvd="<?php echo (int) $day['nvd']; ?>"><?php echo $bar; // Escaped above. ?></button><?php
				else :
					?><span class="cd-bars__day" title="<?php echo esc_attr( $tip ); ?>"><?php echo $bar; // Escaped above. ?></span><?php
				endif;
			endforeach;
			?></div>
			<div class="cd-bars__axis" aria-hidden="true"><span><?php echo esc_html( $format( $dates[0] ) ); ?></span><span><?php echo esc_html( $format( $dates[7] ) ); ?></span><span><?php echo esc_html( $format( $dates[13] ) ); ?></span></div>
			<p class="cd-bars__legend"><span><i></i><?php esc_html_e( 'CVEs published (our NVD index)', 'cyberdat' ); ?></span><span><i class="has-kev"></i><?php esc_html_e( 'day with new CISA KEV entries', 'cyberdat' ); ?></span></p>
			<p id="timeline-summary" class="home-timeline__summary"><?php echo esc_html( sprintf( /* translators: 1: CVE count, 2: KEV count. */ __( '%1$s CVEs published and %2$s entries added to CISA KEV in this period. UTC days; the NVD index is partial.', 'cyberdat' ), number_format_i18n( array_sum( array_column( $days, 'nvd' ) ) ), number_format_i18n( array_sum( array_column( $days, 'kev' ) ) ) ) ); ?></p>
		<?php else : cyberdat_empty( __( 'No daily data right now.', 'cyberdat' ), __( 'The chart returns with the next verified update. No values are estimated.', 'cyberdat' ) ); endif; ?>
	</section>
	<?php get_template_part( 'template-parts/home/threat-pulse' ); ?>
</div>
