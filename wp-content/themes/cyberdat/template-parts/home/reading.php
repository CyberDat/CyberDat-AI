<?php
/** Analysis and guides side by side, only the sections that are open; one alone takes the whole width. $args: exclude. */
defined( 'ABSPATH' ) || exit;
$columns = array(
	array( 'analysis', __( 'Latest Analysis', 'cyberdat' ), array( 'analysis' ), __( 'All analysis', 'cyberdat' ), __( 'No analysis published yet.', 'cyberdat' ) ),
	array( 'guides', __( 'Guides & Learning', 'cyberdat' ), array( 'guides', 'learning' ), __( 'All guides', 'cyberdat' ), __( 'No guides published yet.', 'cyberdat' ) ),
);
foreach ( $columns as $key => $column ) {
	$columns[ $key ][2] = array_values( array_filter( $column[2], 'cyberdat_section_open' ) );
	if ( ! $columns[ $key ][2] ) { unset( $columns[ $key ] ); }
	elseif ( array( 'learning' ) === $columns[ $key ][2] ) { $columns[ $key ][3] = __( 'All learning', 'cyberdat' ); }
}
if ( ! $columns ) { return; }
$single = 1 === count( $columns );
?>
<div class="home-section home-reading<?php echo $single ? ' is-single' : ''; ?>"><?php foreach ( $columns as $column ) : $stories = cyberdat_format_stories( $column[2], 4, $args['exclude'] ?? array() ); $args['exclude'] = array_merge( $args['exclude'] ?? array(), wp_list_pluck( $stories, 'ID' ) ); ?>
	<section class="cd-panel" aria-labelledby="<?php echo esc_attr( $column[0] ); ?>-heading"><?php cyberdat_section_head( $column[1], $column[0] . '-heading', home_url( '/' . $column[2][0] . '/' ), $column[3] ); cyberdat_component( 'list', array( 'stories' => $stories, 'empty' => $column[4], 'row' => $single ) ); ?></section>
<?php endforeach; ?></div>
