<?php
/** AI Security: the newest story across the full width, the next ones in one row below. AI News will reuse this. $args: exclude. */
defined( 'ABSPATH' ) || exit;
$stories = cyberdat_stories( 5, $args['exclude'] ?? array(), array( 'tax_query' => array( array( 'taxonomy' => 'category', 'field' => 'slug', 'terms' => array( 'ai-security' ) ) ) ) );
?>
<section class="home-section" aria-labelledby="ai-heading">
	<?php cyberdat_section_head( __( 'AI Security', 'cyberdat' ), 'ai-heading', home_url( '/topics/ai-security/' ), __( 'All AI Security', 'cyberdat' ) ); ?>
	<?php if ( $stories ) : ?>
		<div class="cd-lead-row"><?php cyberdat_component( 'card', array( 'story' => $stories[0], 'layout' => 'wide', 'excerpt' => 60 ) ); if ( count( $stories ) > 1 ) : ?><div class="cd-panel"><?php cyberdat_component( 'list', array( 'stories' => array_slice( $stories, 1 ), 'row' => true ) ); ?></div><?php endif; ?></div>
	<?php else : cyberdat_empty( __( 'No AI Security stories yet.', 'cyberdat' ) ); endif; ?>
</section>
