<?php
/** Run the unchanged original queue regression with only an isolated DB and in-memory WP authority fixtures. */
define('ABSPATH','/isolated-content-c2/');define('ARRAY_A','ARRAY_A');define('WP_CLI',true);
require __DIR__.'/lib/content-c2-isolated-db.php';
$plugin=__DIR__.'/../wp-content/plugins/cyberdat-content';define('CDCA_DIR',$plugin);
function cdca_stage(){return !($GLOBALS['anonymous_permission_check']??false);}
function current_user_can($cap){return ($GLOBALS['test_user']??0)===1;}
function get_current_user_id(){return $GLOBALS['test_user']??0;}
function wp_set_current_user($id){$GLOBALS['test_user']=$id;}
function get_user_by($field,$value){return (object)['ID'=>1];}
function wp_verify_nonce($nonce,$action){return $nonce==='nonsecret-fixture-nonce';}
function wp_create_nonce($action){return 'nonsecret-fixture-nonce';}
function is_ssl(){return true;}
class WP_Error {}
class WP_REST_Request {public function __construct(...$args){$GLOBALS['anonymous_permission_check']=true;}public function get_header($key){return '';}}
class WP_CLI {public static function line($v){echo $v."\n";}public static function success($v){echo 'PASS: '.$v."\n";}}
foreach(['contracts','evidence','store','research','source-change','enrichment-client','enrichment-store','api','admin'] as $m){require $plugin.'/includes/'.$m.'.php';}
$wpdb=new C2_Test_DB();$wpdb->posts=$wpdb->prefix.'posts';
foreach([$wpdb->posts,$wpdb->prefix.'cdra_items'] as $name){$wpdb->query('CREATE TABLE IF NOT EXISTS '.$name.' (id int PRIMARY KEY)');}
require $plugin.'/tests/database.php';cdca_database_tests();
