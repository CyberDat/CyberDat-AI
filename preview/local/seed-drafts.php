<?php
/** wp eval-file /preview/local/seed-drafts.php : one page /draft-NAME/ for every c2/drafts/NAME.json (drafts of this PC, not in git). */
defined( 'ABSPATH' ) || exit;
foreach ( glob( '/preview/local/c2/drafts/*.json' ) as $file ) {
	$name = basename( $file, '.json' );
	$data = cd_local_c2( $name );
	$old  = get_page_by_path( 'draft-' . $name, OBJECT, 'post' );
	$hero = get_posts( array( 'post_type' => 'attachment', 'numberposts' => 1, 'orderby' => 'ID', 'order' => 'ASC', 'post_mime_type' => 'image' ) );
	$id   = wp_insert_post( wp_slash( array( 'ID' => $old->ID ?? 0, 'post_title' => cdca_story_title( $data['document'], $data['snapshot'] ), 'post_name' => 'draft-' . $name, 'post_content' => 'draft', 'post_status' => 'publish', 'post_date' => gmdate( 'Y-m-d H:i:s', time() - 86400 ), 'post_date_gmt' => gmdate( 'Y-m-d H:i:s', time() - 86400 ),
		'meta_input' => array( '_cdca_c2_document_schema' => $data['document']['schema'], '_cd_local_c2' => $name ) ) ) );
	if ( $hero ) { set_post_thumbnail( $id, $hero[0]->ID ); }
	echo "/draft-$name/\n";
}
