<?php
/** News grid: one large card and up to four small ones. $args: exclude. */
defined( 'ABSPATH' ) || exit;
$stories = cyberdat_format_stories( array( 'news' ), 5, $args['exclude'] ?? array() );
?>
<section class="home-section" aria-labelledby="briefing-heading">
	<?php cyberdat_section_head( __( 'The Briefing', 'cyberdat' ), 'briefing-heading', home_url( '/news/' ), __( 'All news', 'cyberdat' ) ); ?>
	<?php if ( $stories ) : ?>
		<div class="cd-bento"><?php foreach ( $stories as $i => $story ) { cyberdat_component( 'card', array( 'story' => $story, 'feature' => 0 === $i, 'excerpt' => 0 === $i ) ); } ?></div>
	<?php else : cyberdat_empty( __( 'No news stories yet.', 'cyberdat' ), __( 'New stories appear here as soon as an editor publishes them.', 'cyberdat' ) ); endif; ?>
</section>
