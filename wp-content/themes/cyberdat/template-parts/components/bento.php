<?php
/** Grid of one to five stories without holes: the first is large. $args: stories, heading (2|3), eager (first cover is above the fold). */
defined( 'ABSPATH' ) || exit;
$stories = array_slice( array_values( $args['stories'] ?? array() ), 0, 5 );
$count   = count( $stories );
if ( ! $count ) { return; }
// Beside the large card one to four cards fill two columns: a pair, or a wide card where a row has only one.
$layouts = array( 1 => array( 'wide' ), 2 => array( 'feature', 'feature' ), 3 => array( 'feature', 'wide', 'wide' ), 4 => array( 'feature', '', '', 'wide' ), 5 => array( 'feature', '', '', '', '' ) );
?>
<div class="cd-bento cd-bento--<?php echo (int) $count; ?>"><?php foreach ( $stories as $i => $story ) { cyberdat_component( 'card', array( 'story' => $story, 'heading' => $args['heading'] ?? 3, 'eager' => 0 === $i && ! empty( $args['eager'] ), 'layout' => $layouts[ $count ][ $i ], 'excerpt' => 0 === $i ? ( 5 === $count ? 85 : 60 ) : ( $layouts[ $count ][ $i ] ? 24 : 0 ) ) ); } ?></div>
