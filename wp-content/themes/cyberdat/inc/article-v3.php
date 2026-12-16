<?php
/** V3 C2 articles use the same escaped renderer as the review queue. Legacy posts stay unchanged. */
defined('ABSPATH') || exit;
function cyberdat_article_v3_data(){
 if(!is_singular('post')||!function_exists('cdca_preview_article_data')){return null;}
 return cdca_preview_article_data((int)get_queried_object_id());
}
function cyberdat_article_v3_styles(){
 if(is_singular('post')&&in_array(get_post_meta(get_queried_object_id(),'_cdca_c2_document_schema',true),['cyberdat-content-document/3','cyberdat-content-document/4','cyberdat-content-document/5'],true)){
  wp_enqueue_style('cyberdat-article-v3',get_theme_file_uri('/assets/css/article-v3.css'),['cyberdat-main'],cyberdat_theme_asset_version('/assets/css/article-v3.css'));
 }
}
add_action('wp_enqueue_scripts','cyberdat_article_v3_styles',20);
add_action('admin_enqueue_scripts',static function($hook){
 if(($_GET['page']??'')==='cyberdat-content'&&function_exists('cdca_admin_can_view')&&cdca_admin_can_view()){
  wp_enqueue_style('cyberdat-article-v3',get_theme_file_uri('/assets/css/article-v3.css'),[],cyberdat_theme_asset_version('/assets/css/article-v3.css'));
 }
});

add_filter('body_class',static function($classes){if(is_singular('post')&&in_array(get_post_meta(get_queried_object_id(),'_cdca_c2_document_schema',true),['cyberdat-content-document/3','cyberdat-content-document/4','cyberdat-content-document/5'],true)){$classes[]='c2-article-v3';}return $classes;});

add_filter('template_include',static function($template){
 if(cyberdat_article_v3_data()!==null){$file=get_theme_file_path('/single-c2-article.php');if(is_file($file)){return $file;}}
 return $template;
});
