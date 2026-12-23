<?php
/** Topics: the page's own text, a link to every topic with stories, then the newest stories of all topics. */
defined( 'ABSPATH' ) || exit;
get_header();
the_post();
$content = apply_filters( 'the_content', get_the_content() );
$topics  = get_categories( array( 'orderby' => 'name', 'exclude' => array( (int) get_option( 'default_category' ) ) ) );
$stories = cyberdat_stories( 14 );
?>
<header class="section-heading cd-topics">
	<h1><?php echo esc_html( get_the_title() ); ?></h1>
	<div class="archive-description prose"><?php echo $content; // phpcs:ignore WordPress.Security.EscapeOutput -- filtered by core above. ?></div>
	<?php if ( $topics && ! str_contains( $content, '/' . trim( get_option( 'category_base' ) ?: 'category', '/' ) . '/' ) ) : // An editor's own list of topics is not repeated. ?>
		<ul><?php foreach ( $topics as $topic ) : ?><li><a href="<?php echo esc_url( get_category_link( $topic ) ); ?>"><?php echo esc_html( $topic->name ); ?></a></li><?php endforeach; ?></ul>
	<?php endif; ?>
</header>
<?php
if ( $stories ) { cyberdat_section_stories( $stories, true ); } else { cyberdat_empty( __( 'No articles to display', 'cyberdat' ), __( 'New stories appear here as soon as an editor publishes them.', 'cyberdat' ) ); }
get_footer();
