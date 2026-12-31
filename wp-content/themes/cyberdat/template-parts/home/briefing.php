<?php
/** One to five stories of News, the next ones after the lead. $args: stories, lead (bool: the only story stands above, so there is nothing to say here). */
defined( 'ABSPATH' ) || exit;
$stories = $args['stories'] ?? array();
if ( ! $stories && ! empty( $args['lead'] ) ) { return; }
?>
<section class="home-section" aria-labelledby="briefing-heading">
	<?php cyberdat_section_head( __( 'The Briefing', 'cyberdat' ), 'briefing-heading', home_url( '/news/' ), __( 'All news', 'cyberdat' ) ); ?>
	<?php if ( $stories ) : ?>
		<?php cyberdat_component( 'bento', array( 'stories' => $stories ) ); ?>
	<?php else : cyberdat_empty( __( 'No news stories yet.', 'cyberdat' ), __( 'New stories appear here as soon as an editor publishes them.', 'cyberdat' ) ); endif; ?>
</section>
