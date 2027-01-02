<?php
/**
 * The head of a section: a band with its heading, a sentence and a moving picture, on the first page of Home, News, Cybersecurity, AI, Tools,
 * Guides and Threat Intelligence, and the topic tiles of News. What the picture shows comes from published stories, the tool catalogue and the
 * snapshot of the threat map. The drawing is in assets/js/section-scenes/; without it the background and the text remain.
 */
defined( 'ABSPATH' ) || exit;

const CYBERDAT_SCENE_STORIES = 12; // headlines on the wall of News, at most
const CYBERDAT_SCENE_PLACES  = 4;  // countries on the globe, at most

/** The section this request opens with its band, '' for every other page: a later page of a list and an error page have none. */
function cyberdat_section_hero_key() {
	$news = cyberdat_news_request();
	if ( $news ) { return is_404() || 1 !== $news['page'] ? '' : ( '' === $news['topic'] ? 'news' : $news['topic'] ); }
	if ( cyberdat_design_is_home() ) { return 'home'; }
	if ( is_page_template( 'page-templates/tools.php' ) ) { return 'tools'; }
	if ( cyberdat_is_guides_hub() ) { return 'guides'; }
	return cyberdat_is_intelligence_page() ? 'intelligence' : '';
}

/** The file of the picture. A topic without one of its own (Crypto security) has that of Cybersecurity. */
function cyberdat_section_hero_scene( $key ) {
	return in_array( $key, array( 'home', 'news', 'ai', 'tools', 'guides', 'intelligence' ), true ) ? $key : 'cyber';
}

/* translators: %s: number of stories. */
function cyberdat_count_stories( $count ) { return $count > 0 ? sprintf( _n( '%s story', '%s stories', $count, 'cyberdat' ), number_format_i18n( $count ) ) : ''; }
/* translators: %s: number of tools. */
function cyberdat_count_tools( $count ) { return $count > 0 ? sprintf( _n( '%s free tool', '%s free tools', $count, 'cyberdat' ), number_format_i18n( $count ) ) : ''; }

/* translators: %s: number of guides. */
function cyberdat_count_guides( $count ) { return $count > 0 ? sprintf( _n( '%s guide', '%s guides', $count, 'cyberdat' ), number_format_i18n( $count ) ) : ''; }

/** The newest stories for the wall: headline, drawing, tone, a number of its own for the drawing, time. A drawing belongs to its story and never changes. */
function cyberdat_scene_stories( $rows ) {
	$rows  = array_column( array_slice( $rows, 0, CYBERDAT_SCENE_STORIES ), null, 0 );
	$posts = $rows ? cyberdat_news_posts( '', CYBERDAT_SCENE_STORIES ) : array();
	$out   = array();
	foreach ( $posts as $post ) {
		$row = $rows[ $post->ID ] ?? null;
		if ( ! $row ) { continue; }
		$seed  = crc32( 'story-' . $post->ID ) % 100000;
		$kinds = 'ai' === $row[1] ? array( 'chip', 'net' ) : array( 'code', 'key', 'tree', 'chart', 'rack', 'bars' );
		$out[] = array( 'title' => trim( html_entity_decode( wp_strip_all_tags( get_the_title( $post ) ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ), 'art' => $kinds[ $seed % count( $kinds ) ], 'tone' => $row[3] ? 'exploited' : ( 'ai' === $row[1] ? 'ai' : 'cyber' ), 'seed' => $seed, 'time' => $row[2] );
	}
	return $out;
}

/** The CVE of the newest published story with the label Actively exploited, '' without one. */
function cyberdat_scene_cve( $topic ) {
	$row  = cyberdat_news_rows( $topic, 'exploited' )[0] ?? cyberdat_news_rows( 'cyber', 'exploited' )[0] ?? null;
	$post = $row ? get_post( $row[0] ) : null;
	return $post ? cyberdat_story_kev( $post ) : '';
}

/**
 * The first countries of the DDoS layer in seven days, as the map below has them: name, share in per cent, latitude, longitude. Only while
 * that layer is up to date; none otherwise. The points are those of assets/maps/country-points.json.
 */
function cyberdat_scene_places( $snapshot, $now ) {
	if ( ! $snapshot ) { return array(); }
	foreach ( CDTM_View::model( $snapshot, $now )['layers'] as $layer ) {
		if ( 'radar' !== $layer['id'] || 'ok' !== $layer['status'] ) { continue; }
		$points = json_decode( (string) file_get_contents( get_theme_file_path( '/assets/maps/country-points.json' ) ), true )['points'] ?? array();
		$out    = array();
		foreach ( array_slice( $layer['periods']['7d']['top'], 0, CYBERDAT_SCENE_PLACES ) as $row ) {
			$point = $points[ $row['cc'] ] ?? null;
			if ( $point ) { $out[] = array( 'name' => (string) $row['name'], 'share' => round( (float) $row['n'], 1 ), 'lat' => $point[0], 'lon' => $point[1] ); }
		}
		return $out;
	}
	return array();
}

/** Names that fit on a small card. Any other tool keeps its own, and the picture presses it into the width. */
function cyberdat_scene_tools() {
	$short = array(
		'email-header-analyzer' => 'Email Headers', 'log-anonymizer' => 'Log Anonymizer', 'prompt-injection-detector' => 'Prompt Injection', 'lotl-command-analyzer' => 'LOTL Commands',
		'agent-leak-inspector' => 'Agent Leaks', 'mcp-security-checker' => 'MCP Checker', 'yara-sigma-validator' => 'YARA & Sigma', 'mitre-atlas-mapper' => 'ATLAS Mapper',
		'container-hardening-audit' => 'Container Audit', 'ai-model-bom' => 'AI Model BOM', 'prompt-injection-test-bench' => 'Test Bench', 'cvss-calculator' => 'CVSS Calculator',
	);
	return array_map( static function ( $tool ) use ( $short ) {
		return array( 'name' => $short[ $tool['slug'] ] ?? (string) $tool['title'], 'art' => 'art-' . $tool['slug'] . '-e' ); // The id of the gradient in template-parts/tool-art/<slug>.svg, which stands on the card.
	}, cyberdat_available_tools() );
}

/** Everything the band says: title, text, facts (HTML, escaped here), links ([label, address]), and data for the picture. */
function cyberdat_section_hero_content( $key ) {
	$plain = static function ( ...$facts ) { return array_map( 'esc_html', array_values( array_filter( $facts, 'strlen' ) ) ); };
	switch ( $key ) {
		case 'home':
			return array(
				'title' => __( 'Understand the threat. Stay ahead of it.', 'cyberdat' ), 'text' => __( 'Cybersecurity and AI news, free security tools and a live threat map in one place.', 'cyberdat' ),
				'facts' => $plain( cyberdat_count_stories( count( cyberdat_news_rows() ) ), cyberdat_count_tools( count( cyberdat_available_tools() ) ) ),
				'data'  => array( 'logo' => get_theme_file_uri( '/assets/branding/3b/cyberdat-3b-horizontal-dark-bg.svg' ) ),
			);
		case 'news':
			$rows  = cyberdat_news_rows();
			$last  = $rows ? get_post( $rows[0][0] ) : null;
			$facts = $plain( cyberdat_count_stories( count( $rows ) ) );
			/* translators: %s: time of the newest story. */
			if ( $last ) { $facts[] = sprintf( esc_html__( 'Latest: %s', 'cyberdat' ), cyberdat_news_clock( $last ) ); }
			return array(
				'title' => cyberdat_news_heading(), 'text' => __( 'What happened, why it matters and what to do. Every story is approved by a human before it goes live.', 'cyberdat' ),
				'facts' => $facts, 'data' => array( 'stories' => cyberdat_scene_stories( $rows ) ),
			);
		case 'tools':
			$tools = cyberdat_scene_tools();
			return array(
				'title' => __( 'Cybersecurity Tools', 'cyberdat' ), 'text' => __( 'Practical tools for security analysis, threat detection, and AI security.', 'cyberdat' ),
				'facts' => $plain( __( 'Runs in your browser', 'cyberdat' ), cyberdat_count_tools( count( $tools ) ), __( 'Your investigation. Your judgment.', 'cyberdat' ) ),
				'data'  => array( 'tools' => $tools ),
			);
		case 'guides':
			$names = cyberdat_guide_names();
			$hub   = cyberdat_guide_book()['hub'];
			return array( 'title' => $hub['h1'], 'text' => $hub['text'], 'facts' => $plain( cyberdat_count_guides( count( $names ) ) ), 'data' => array( 'guides' => $names ) );
		case 'intelligence':
			$places = cyberdat_scene_places( cyberdat_threat_map_snapshot(), time() );
			$links  = array( array( __( 'Global Threat Map', 'cyberdat' ), '#global-threat-map' ), array( __( 'Intelligence Overview', 'cyberdat' ), '#threat-dashboard' ) );
			if ( cyberdat_section_open( 'guides' ) ) { $links[] = array( __( 'Security Guides', 'cyberdat' ), home_url( '/guides/' ) ); }
			return array(
				'title' => __( 'Threat Intelligence', 'cyberdat' ), 'text' => __( 'Where attacks land and what is being exploited, from public sources. Country totals only, no guesses about who is behind it.', 'cyberdat' ),
				'facts' => $places ? $plain( __( 'DDoS targets, 7 days', 'cyberdat' ), __( 'Cloudflare Radar', 'cyberdat' ) ) : array(), // They name what the beacons show.
				'links' => $links, 'label' => __( 'Intelligence sections', 'cyberdat' ), 'data' => array( 'places' => $places ),
			);
	}
	$text = 'ai' === $key ? __( 'Models, tools and hardware, and the rules for them. Facts from the makers, without the advertising.', 'cyberdat' ) : __( 'Vulnerabilities and attacks, explained step by step: who is affected, which version fixes it, what to do now.', 'cyberdat' );
	return array(
		'title' => cyberdat_news_topics()[ $key ]['title'], 'text' => 'crypto' === $key ? cyberdat_news_topics()[ $key ]['about'] : $text, 'facts' => $plain( cyberdat_count_stories( count( cyberdat_news_rows( $key ) ) ) ),
		'data'  => 'ai' === $key ? array() : array( 'cve' => cyberdat_scene_cve( $key ) ),
	);
}

/** JSON for a script element: no character of a headline can end it or start markup. */
function cyberdat_scene_json( $data ) {
	return (string) wp_json_encode( (object) $data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE );
}

/** The band of this request, nothing on a page without one. $own_pause: false where the page has a Pause button that stops the picture as well. */
function cyberdat_section_hero( $own_pause = true ) {
	$key = cyberdat_section_hero_key();
	if ( '' === $key ) { return; }
	get_template_part( 'template-parts/components/section-hero', null, cyberdat_section_hero_content( $key ) + array( 'key' => $key, 'scene' => cyberdat_section_hero_scene( $key ), 'pause' => $own_pause, 'links' => array(), 'label' => '' ) );
}

/** The topic tiles of News: [title, text, address, scene]. A tile needs a published story, and one tile alone is no choice. */
function cyberdat_news_tiles() {
	$tiles = array();
	foreach ( array(
		array( __( 'Vulnerabilities', 'cyberdat' ), __( 'The hole, the versions, the fix.', 'cyberdat' ), 'cyber', 'vulnerabilities', 'cyber' ),
		array( __( 'Investigations', 'cyberdat' ), __( 'Who was hit and how it went.', 'cyberdat' ), 'cyber', 'investigations', 'spread' ),
		array( __( 'AI', 'cyberdat' ), __( 'Models, tools and the rules for them.', 'cyberdat' ), 'ai', '', 'ai' ),
	) as list( $title, $text, $topic, $show, $scene ) ) {
		if ( cyberdat_news_rows( $topic, $show ) ) { $tiles[] = array( 'title' => $title, 'text' => $text, 'url' => cyberdat_news_url( $topic, $show ), 'scene' => $scene ); }
	}
	return count( $tiles ) > 1 ? $tiles : array();
}

function cyberdat_scene_path( $scene ) { return '/assets/js/section-scenes/' . $scene . '.js'; }
/** The address of a scene for the tiles, which fetch it later. */
function cyberdat_scene_url( $scene ) { return add_query_arg( 'ver', cyberdat_theme_asset_version( cyberdat_scene_path( $scene ) ), get_theme_file_uri( cyberdat_scene_path( $scene ) ) ); }

add_action( 'wp_enqueue_scripts', static function () {
	$key = cyberdat_section_hero_key();
	if ( '' === $key ) { return; }
	cyberdat_design_style( 'cyberdat-section-hero', '/assets/css/section-hero.css', array( 'cyberdat-design' ) );
	// The engine first: a script with defer runs in the order of the page.
	cyberdat_design_script( 'cyberdat-scene-engine', cyberdat_scene_path( 'engine' ) );
	cyberdat_design_script( 'cyberdat-scene', cyberdat_scene_path( cyberdat_section_hero_scene( $key ) ) );
}, 32 );
add_filter( 'body_class', static function ( $classes ) { if ( '' !== cyberdat_section_hero_key() ) { $classes[] = 'has-section-hero'; } return $classes; } );
