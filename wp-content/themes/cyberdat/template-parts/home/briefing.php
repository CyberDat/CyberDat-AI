<?php
/** News grid without holes for one to five stories. $args: exclude. */
defined( 'ABSPATH' ) || exit;
$stories = cyberdat_format_stories( array( 'news' ), 5, $args['exclude'] ?? array() );
$count   = count( $stories );
// The first story is large; beside it one to four cards fill two columns: a pair, or a wide card where a row has only one.
$layouts = array( 1 => array( 'wide' ), 2 => array( 'feature', 'feature' ), 3 => array( 'feature', 'wide', 'wide' ), 4 => array( 'feature', '', '', 'wide' ), 5 => array( 'feature', '', '', '', '' ) );
?>
<section class="home-section" aria-labelledby="briefing-heading">
	<?php cyberdat_section_head( __( 'The Briefing', 'cyberdat' ), 'briefing-heading', home_url( '/news/' ), __( 'All news', 'cyberdat' ) ); ?>
	<?php if ( $stories ) : ?>
		<div class="cd-bento cd-bento--<?php echo (int) $count; ?>"><?php foreach ( $stories as $i => $story ) { cyberdat_component( 'card', array( 'story' => $story, 'layout' => $layouts[ $count ][ $i ], 'excerpt' => 0 === $i ? ( 5 === $count ? 85 : 60 ) : ( $layouts[ $count ][ $i ] ? 24 : 0 ) ) ); } ?></div>
	<?php else : cyberdat_empty( __( 'No news stories yet.', 'cyberdat' ), __( 'New stories appear here as soon as an editor publishes them.', 'cyberdat' ) ); endif; ?>
</section>
