<?php
declare(strict_types=1);
// Isolate the CLI boundary, including the real Quiet logger's suppression of info().
define('ABSPATH','/isolated-c2-cli/');define('WP_CLI',true);
class WP_CLI {public static function log($value):void{} public static function add_command(...$args):void{}}
function cdca_stage(){return true;}function current_user_can($cap){return true;}
class CDCA_C2_Error {public static function need($ok,$code){if(!$ok){throw new RuntimeException($code);}}}
class CDCA_C2_Config {public static function load(){return new self();}}
class CDCA_C2_Schema {public static function story(){return new self();}public function caps(){return [];}}
class CDCA_C2_Facts {public function __construct(...$args){}}
class CDCA_C2_Store {public function __construct(...$args){}}
class CDCA_C2_Auto_Busy extends RuntimeException {}
class CDCA_C2_Auto_Import {
 public function __construct(...$args){}
 public function control(){return ['enabled'=>0,'daily_limit'=>6,'summary_time'=>'08:00'];}
 public function remaining(){return 6;}
 public function tick($dry){return ['enabled'=>false,'created'=>[],'scanned'=>0];}
 public function lock($f){return $f();}
 public function summary(){if($GLOBALS['busy']??false){throw new CDCA_C2_Auto_Busy('AUTO_IMPORT_BUSY');}return ['enabled'=>false];}
}
// Jobs whose source changed are looked at first, so that their requests are answered in the same cycle.
class CDCA_C2_Source_Queue {public static array $order=[];public static function sweep($s){self::$order[]=CDCA_C2_Rewrite::$calls;return count(self::$order)>1?[['job_id'=>8,'done'=>'asked']]:[];}}
// Articles the owner wants written again are collected by the tick, never by a trial run.
class CDCA_C2_Rewrite {public static int $calls=0;public static function collect($auto){self::$calls++;return self::$calls>1?[['job_id'=>7,'done'=>true,'code'=>'']]:[];}}
require __DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/cli.php';
foreach(['inspect','tick','dry-run','summary'] as $action){ob_start();(new CDCA_C2_CLI())->auto([$action],[]);$raw=ob_get_clean();$data=json_decode($raw,true,512,JSON_THROW_ON_ERROR);if(!is_array($data)||!str_ends_with($raw,"\n")){throw new RuntimeException('CLI_MACHINE_JSON');}if($action==='inspect'&&($data['remaining']!==6||$data['control']['enabled']!==0)){throw new RuntimeException('CLI_INSPECT');}if($action!=='inspect'&&$data['enabled']!==false){throw new RuntimeException('CLI_OFF');}}
if(CDCA_C2_Rewrite::$calls!==1){throw new RuntimeException('CLI_TRIAL_RUN_COLLECTS');}ob_start();(new CDCA_C2_CLI())->auto(['tick'],[]);$again=json_decode(ob_get_clean(),true);if(($again['rewritten'][0]['job_id']??0)!==7){throw new RuntimeException('CLI_REWRITTEN');}if(CDCA_C2_Source_Queue::$order!==[0,1]||($again['sources'][0]??null)!==['job_id'=>8,'done'=>'asked']){throw new RuntimeException('CLI_CHANGED_SOURCES_FIRST');}
$GLOBALS['busy']=true;ob_start();(new CDCA_C2_CLI())->auto(['summary'],[]);$b=json_decode(ob_get_clean(),true);if(($b['busy']??false)!==true||$b['system_errors']!==[]){throw new RuntimeException('CLI_BUSY_IS_NOT_FAILURE');}$unit=file_get_contents(__DIR__.'/../ops/content-c2/cyberdat-content-c2-wake.service');if(preg_match('/ cyberdat-content c2 ([a-z_-]+)$/m',$unit,$m)!==1||!(new ReflectionClass(CDCA_C2_CLI::class))->hasMethod($m[1])){throw new RuntimeException('WAKE_UNIT_CLI_COMMAND_NOT_REGISTERED');}echo json_encode(['status'=>'PASS','quiet_cli_json_checks'=>8]),"\n";
