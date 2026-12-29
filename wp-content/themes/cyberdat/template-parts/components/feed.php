<?php
/** Stream of story cards; on phones a compact list. $args: stories, heading (2|3), eager (no larger story above). */
defined( 'ABSPATH' ) || exit;
$stories = array_values( $args['stories'] ?? array() );
if ( ! $stories ) { return; }
?>
<div class="cd-feed"><?php foreach ( $stories as $i => $story ) { cyberdat_component( 'card', array( 'story' => $story, 'heading' => $args['heading'] ?? 3, 'eager' => 0 === $i && ! empty( $args['eager'] ), 'excerpt' => 24 ) ); } ?></div>
