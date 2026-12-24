<?php
/** Every C2 admin page opens through the real WordPress menu and access code, in both plugin load orders. One process per case. */
$core=getenv('CDCA_C2_TEST_WP_ROOT')?:($argv[1]??'');if(!is_file($core.'/wp-admin/includes/plugin.php')){fwrite(STDERR,"WordPress source is required\n");exit(2);}
$pages=['cyberdat-content'=>'cdca_admin_page','cyberdat-publications'=>'cdca_publication_page','cyberdat-vendor-logos'=>'cdca_cover_library_page','cyberdat-c2-auto-import'=>'cdca_auto_page','cyberdat-c2-wake'=>'cdca_wake_settings_page','cyberdat-story-sources'=>'cdca_story_sources_page'];
if(($argv[2]??'')!=='case'){
 $n=0;foreach(['content_first','research_first','unauthorized'] as $case){foreach(array_keys($pages) as $page){$out=[];exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg(__FILE__).' '.escapeshellarg($core).' case '.$case.' '.$page.' 2>&1',$out,$code);if($code!==0){fwrite(STDERR,"FAIL $case $page: ".implode("\n",$out)."\n");exit(1);}++$n;}}
 echo json_encode(['status'=>'PASS','admin_menu_checks'=>$n]),"\n";exit;
}
[, , ,$case,$page]=$argv;$GLOBALS['allowed']=$case!=='unauthorized';
define('ABSPATH',$core.'/');define('WP_PLUGIN_DIR',$core.'/wp-content/plugins');define('WPMU_PLUGIN_DIR',$core.'/wp-content/mu-plugins');$GLOBALS['wp_plugin_paths']=[];
require $core.'/wp-includes/plugin.php';require $core.'/wp-admin/includes/plugin.php';
function wp_normalize_path($v){return str_replace('\\','/',$v);}function sanitize_title($v){return strtolower(preg_replace('/[^a-z0-9]+/i','-',$v));}function set_url_scheme($v){return $v;}function current_user_can($v){return $GLOBALS['allowed'];}function cdca_stage(){return true;}
foreach(['menu','submenu','admin_page_hooks','_registered_pages','_parent_pages','_wp_real_parent_file','_wp_menu_nopriv','_wp_submenu_nopriv'] as $v){$GLOBALS[$v]=[];}$GLOBALS['parent_file']='';$GLOBALS['typenow']='';$GLOBALS['pagenow']='admin.php';$GLOBALS['plugin_page']=$page;
$plugins=dirname(__DIR__).'/wp-content/plugins';
$content=static function()use($plugins){$i=$plugins.'/cyberdat-content/includes/';foreach(['admin.php','publication-admin.php','cover/hooks.php','story-admin.php','c2/auto-admin.php'] as $f){require_once $i.$f;}cdca_admin_hooks();cdca_publication_admin_hooks();cdca_cover_hooks();cdca_story_admin_hooks();cdca_auto_hooks();};
$research=static function()use($plugins){require_once $plugins.'/cyberdat-research/includes/admin.php';cdra_admin_hooks();};
if($case==='research_first'){$research();$content();}else{$content();$research();}
do_action('admin_menu');
if(user_can_access_admin_page()!==$GLOBALS['allowed']){fwrite(STDERR,'access is wrong; expected hook '.get_plugin_page_hookname($page,'cyberdat-research').', registered '.implode(',',array_keys($GLOBALS['_registered_pages'])));exit(1);}
if($GLOBALS['allowed']&&!has_action('cyberdat_page_'.$page,$pages[$page])){fwrite(STDERR,'the page callback is not bound to the parent menu');exit(1);}
