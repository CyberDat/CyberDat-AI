<?php
/** AI News: the newest story across the full width, the next ones in one row below. Without stories that are not above, no block. $args: stories. */
defined( 'ABSPATH' ) || exit;
$stories = $args['stories'] ?? array();
if ( ! $stories ) { return; }
?>
<section class="home-section" aria-labelledby="ai-heading">
	<?php cyberdat_section_head( __( 'AI News', 'cyberdat' ), 'ai-heading', cyberdat_news_url( 'ai' ), __( 'All AI News', 'cyberdat' ) ); ?>
	<div class="cd-lead-row"><?php cyberdat_component( 'card', array( 'story' => $stories[0], 'layout' => 'wide', 'excerpt' => 60 ) ); if ( count( $stories ) > 1 ) : ?><div class="cd-panel"><?php cyberdat_component( 'list', array( 'stories' => array_slice( $stories, 1 ), 'row' => true ) ); ?></div><?php endif; ?></div>
</section>
