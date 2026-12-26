<?php
/** Real WordPress APIs, isolated Unix-socket SQL/database/content tree; never wp-load.php/live config. */
declare(strict_types=1);
define('CDCA_C2_ISOLATED_TEST',true);
$socket=getenv('CDCA_C2_TEST_SOCKET');$core=getenv('CDCA_C2_TEST_WP_ROOT');
if(!$socket||!str_starts_with($socket,'/home/cyberdat/cyberdat-deploy/content-c2-build-runtime/')&&!str_starts_with($socket,'/tmp/cyberdat-c2-ci/')){throw new RuntimeException('Explicit isolated test socket required.');}
if(realpath($socket)!==$socket){throw new RuntimeException('Resolved isolated socket required; no traversal or symlink.');}
if(!$core||!is_file($core.'/wp-settings.php')){throw new RuntimeException('Explicit WordPress test source required.');}
mysqli_report(MYSQLI_REPORT_OFF);$connection=new mysqli('localhost','root','','',0,$socket);
if($connection->connect_errno){throw new RuntimeException('Isolated database unavailable.');}
$database='cdca_admin_hook_wp_isolated';$connection->query('DROP DATABASE IF EXISTS '.$database);$connection->query('CREATE DATABASE '.$database.' CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
$temporary=sys_get_temp_dir().'/c2-preview-wp-'.bin2hex(random_bytes(6));mkdir($temporary,0700);mkdir($temporary.'/plugins',0700);mkdir($temporary.'/mu-plugins',0700);mkdir($temporary.'/themes',0700);
define('ABSPATH',rtrim($core,'/').'/');define('WP_CONTENT_DIR',$temporary);define('WP_PLUGIN_DIR',$temporary.'/plugins');define('WPMU_PLUGIN_DIR',$temporary.'/mu-plugins');
define('DB_NAME',$database);define('DB_USER','root');define('DB_PASSWORD','');define('DB_HOST','localhost:'.$socket);define('DB_CHARSET','utf8mb4');define('DB_COLLATE','');
define('WP_HOME','https://example.invalid');define('WP_SITEURL','https://example.invalid');define('WP_INSTALLING',true);define('DISABLE_WP_CRON',true);define('WP_CACHE',false);define('WP_DEBUG',false);define('WP_ENVIRONMENT_TYPE','local');
foreach(['AUTH_KEY','SECURE_AUTH_KEY','LOGGED_IN_KEY','NONCE_KEY','AUTH_SALT','SECURE_AUTH_SALT','LOGGED_IN_SALT','NONCE_SALT'] as $name){define($name,hash('sha256','synthetic-preview-'.$name));}
$table_prefix='preview_wp_';$_SERVER['HTTP_HOST']='example.invalid';$_SERVER['SERVER_NAME']='example.invalid';$_SERVER['HTTPS']='on';$_SERVER['REQUEST_METHOD']='GET';$_SERVER['REQUEST_URI']='/';$_SERVER['PHP_SELF']='/index.php';$_SERVER['DOCUMENT_ROOT']=$temporary;
require_once ABSPATH.'wp-includes/plugin.php';
$network=0;add_filter('pre_http_request',static function()use(&$network){++$network;return new WP_Error('isolated_no_network','Network disabled in isolated test.');},PHP_INT_MAX);
add_filter('pre_wp_mail',static fn()=>true);add_filter('flush_rewrite_rules_hard','__return_false');
require ABSPATH.'wp-settings.php';require_once ABSPATH.'wp-admin/includes/upgrade.php';
$result=wp_install('Synthetic preview fixture','previewadmin','admin@example.invalid',false,'',hash('sha256','synthetic-preview-password'));
function cdca_stage(){return true;}
require_once ABSPATH.'wp-admin/includes/admin.php';
$plugin=__DIR__.'/../wp-content/plugins/cyberdat-content';
define('CDCA_C2_CONFIG',$temporary.'/no-worker-secret.php');
foreach(['contracts','store','admin','preview','publication','publication-admin'] as $m){require_once $plugin.'/includes/'.$m.'.php';}
require_once $plugin.'/includes/c2/bootstrap.php';require_once $plugin.'/includes/story-admin.php';
wp_set_current_user((int)$result['user_id']);global $wpdb;$store=new CDCA_Store();
foreach(array_merge(CDCA_Store::schemas($store->p,$wpdb->get_charset_collate()),CDCA_C2_Store::c2Schemas($store->p,$wpdb->get_charset_collate()),CDCA_C2_Auto_Import::schemas($store->p,$wpdb->get_charset_collate()),[CDCA_Publications::schema($store->p,$wpdb->get_charset_collate())]) as $ddl){if($wpdb->query($ddl)===false)throw new RuntimeException('isolated admin schema: '.$wpdb->last_error);}
$wpdb->insert($store->p.'c2_import_control',['id'=>1,'enabled'=>0,'daily_limit'=>6,'summary_time'=>'08:00','revision'=>1,'updated'=>time()]);
$editorial=$temporary.'/editorial';mkdir($editorial,0700);$GLOBALS['cdca_story_data_root']=$editorial;
$callbacks=['cdca_auto_page','cdca_investigation_page','cdca_wake_settings_page','cdca_story_sources_page','cdca_admin_page','cdca_cover_library_page','cdca_publication_page'];$network=0;$done=[];
try{
 foreach($callbacks as $callback){$hook='synthetic_admin_'.$callback;add_action($hook,$callback);ob_start();try{do_action($hook,'');$html=ob_get_contents();}finally{ob_end_clean();}if($wpdb->last_error!==''||!str_contains($html,'<h1')||strlen($html)<100)throw new RuntimeException('admin render failed '.$callback);$done[]=$callback;}
 if($network!==0)throw new RuntimeException('admin page performed HTTP');
 if((int)$wpdb->get_var('SELECT COUNT(*) FROM '.$store->p.'jobs')!==0)throw new RuntimeException('admin render created a job');
 echo json_encode(['status'=>'PASS','wordpress_empty_string_callbacks'=>$done,'network'=>0]),"\n";
}finally{
 if(!str_starts_with($database,'cdca_admin_hook_'))throw new RuntimeException('isolated database identity');$connection->query('DROP DATABASE '.$database);
}
