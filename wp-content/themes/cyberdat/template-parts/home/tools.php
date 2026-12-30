<?php
/** Three tools with a real example each; the count is the number of published tool pages. */
defined( 'ABSPATH' ) || exit;
$tools = cyberdat_available_tools();
$hub   = get_page_by_path( 'tools' );
if ( ! $tools ) { return; }
?>
<section class="home-section" aria-labelledby="tools-heading">
	<?php cyberdat_section_head( __( 'Free security tools that run in your browser', 'cyberdat' ), 'tools-heading', $hub && 'publish' === $hub->post_status ? get_permalink( $hub ) : '', sprintf( /* translators: %d: number of tools. */ _n( 'All %d tool', 'All %d tools', count( $tools ), 'cyberdat' ), count( $tools ) ) ); ?>
	<div class="tools-roadmap-grid home-tools"><?php foreach ( array_slice( $tools, 0, 3 ) as $tool ) { cyberdat_component( 'tool-card', array( 'tool' => $tool ) ); } ?></div>
</section>
