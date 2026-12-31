<?php
/** Editor-only C2 document/3 page; historical posts keep the original theme hierarchy. */
defined('ABSPATH') || exit;
$article=cyberdat_article_v3_data();
if($article===null){wp_die('Preview unavailable.','Preview',['response'=>404]);}
get_header();
echo '<div class="content-column--article-v3">';
echo cyberdat_readers_article(cyberdat_cvss_link_scores(cyberdat_mark_headline(cdca_article_render($article['document'],$article['snapshot'],['id'=>$article['id'],'hero'=>$article['hero']??null,'editor_approved'=>$article['editor_approved']??false,'date'=>get_the_date('j M Y')]))),cyberdat_article_names($article));
echo '</div>';
get_footer();
