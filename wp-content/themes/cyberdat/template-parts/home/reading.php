<?php
/** Analysis and guides side by side. $args: exclude. */
defined( 'ABSPATH' ) || exit;
$columns = array(
	array( 'analysis', __( 'Latest Analysis', 'cyberdat' ), array( 'analysis' ), '/analysis/', __( 'All analysis', 'cyberdat' ), __( 'No analysis published yet.', 'cyberdat' ) ),
	array( 'guides', __( 'Guides & Learning', 'cyberdat' ), array( 'guides', 'learning' ), '/guides/', __( 'All guides', 'cyberdat' ), __( 'No guides published yet.', 'cyberdat' ) ),
);
?>
<div class="home-section home-reading"><?php foreach ( $columns as $column ) : ?>
	<section class="cd-panel" aria-labelledby="<?php echo esc_attr( $column[0] ); ?>-heading"><?php cyberdat_section_head( $column[1], $column[0] . '-heading', home_url( $column[3] ), $column[4] ); cyberdat_component( 'list', array( 'stories' => cyberdat_format_stories( $column[2], 4, $args['exclude'] ?? array() ), 'empty' => $column[5] ) ); ?></section>
<?php endforeach; ?></div>
