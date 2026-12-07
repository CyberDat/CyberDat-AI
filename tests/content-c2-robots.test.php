<?php
declare(strict_types=1);
define('ABSPATH','/isolated-c2/');define('CDCA_C2_ISOLATED_TEST',true);
$p=__DIR__.'/../wp-content/plugins/cyberdat-content';require $p.'/includes/contracts.php';
foreach(['error','json','unicode','schema','facts','config','snapshot','enrichment','enrichment-state'] as $m){require_once $p.'/includes/c2/'.$m.'.php';}
$checks=[];function rbCheck(string $id,bool $ok): void {global $checks;$checks[$id]=$ok;if(!$ok){throw new RuntimeException('FAIL '.$id);}}
$cases=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/examples.robots-cases.json'),true);
foreach($cases['cases'] as $c){$i=$c['input'];$r=CDCA_C2_Robots::plan($i,$i['path'],$i['elapsed'],$i['since_last']);rbCheck($c['id'],$r==$c['expected']);}
class C2_Robots_Fixture_HTTP extends CDCA_C2_Vendor_HTTP {
 public float $clock=1000;public array $calls=[];public array $waits=[];
 public function __construct(private array $fixtures){parent::__construct();}
 protected function now(): float {return $this->clock;}
 protected function policy(string $url): void {}
 protected function resolve(string $host): array {return ['8.8.8.8'];}
 protected function wait(float $seconds): void {$this->waits[]=$seconds;$this->clock+=$seconds;}
 protected function send(string $url,array $p,string $ip,int $limit): array {$path=$p['path'];$this->calls[]=['path'=>$path,'at'=>$this->clock];$r=$this->fixtures[$path]??['http'=>200,'headers'=>[],'body'=>'synthetic'];$this->clock+=$r['seconds']??0;unset($r['seconds']);return $r;}
}
foreach([404,403,204] as $status){$h=new C2_Robots_Fixture_HTTP(['/robots.txt'=>['http'=>$status,'headers'=>[],'body'=>'']]);$r=$h->fetch('https://drupal.org/advisory');rbCheck('http/'.$status.'-then-document',!isset($r['error'])&&array_column($h->calls,'path')===['/robots.txt','/advisory']);}
foreach([['http'=>500,'headers'=>[],'body'=>'unavailable'],['http'=>503,'headers'=>['retry-after'=>'600'],'body'=>'unavailable'],['error'=>'REQUEST_TIMEOUT'],['error'=>'HTTP_ERROR']] as $n=>$robot){$h=new C2_Robots_Fixture_HTTP(['/robots.txt'=>$robot]);$r=$h->fetch('https://drupal.org/advisory');$again=$h->fetch('https://drupal.org/another');rbCheck('http/unreachable-'.$n,$r['error']==='ROBOTS_UNREACHABLE'&&$r['retry_after']>=300&&$again['error']==='ROBOTS_UNREACHABLE'&&count($h->calls)===1);}
$h=new C2_Robots_Fixture_HTTP(['/robots.txt'=>['http'=>200,'headers'=>[],'body'=>"User-agent: *\nCrawl-delay: 10\n"]]);$h->fetch('https://drupal.org/advisory');$h->fetch('https://drupal.org/another');rbCheck('http/delay-all-requests',array_column($h->calls,'at')===[1000.0,1010.0,1020.0]);
$h=new C2_Robots_Fixture_HTTP(['/robots.txt'=>['http'=>200,'headers'=>[],'body'=>"User-agent: *\nCrawl-delay: 101\n"]]);$r=$h->fetch('https://drupal.org/advisory');rbCheck('http/exceeds-no-sleep-no-document',$r['error']==='ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET'&&count($h->calls)===1&&array_sum($h->waits)===0.0);
$h=new C2_Robots_Fixture_HTTP(['/robots.txt'=>['http'=>200,'headers'=>[],'body'=>"User-agent: *\nCrawl-delay: 10\n"],'/advisory'=>['http'=>302,'headers'=>['location'=>'/final'],'body'=>'']]);$h->fetch('https://drupal.org/advisory');rbCheck('http/redirect-delay',array_column($h->calls,'at')===[1000.0,1010.0,1020.0]);
$h=new C2_Robots_Fixture_HTTP(['/robots.txt'=>['http'=>200,'headers'=>[],'body'=>"User-agent: *\nCrawl-delay: 10\n"]]);$h->fetch('https://drupal.org/advisory');$h->clock=1100;$h->fetch('https://drupal.org/another');$r=$h->fetch('https://drupal.org/last');rbCheck('http/earlier-time-counts',$r['error']==='ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET'&&count($h->calls)===3);
$h=new C2_Robots_Fixture_HTTP(['/robots.txt'=>['http'=>429,'headers'=>['retry-after'=>'600'],'body'=>'']]);$r=$h->fetch('https://drupal.org/advisory');rbCheck('http/429-retry-after-preserved',$r['error']==='HTTP_ERROR'&&$r['retry_after']===600&&count($h->calls)===1);
$cycle=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/examples.cycle.json'),true);$in=$cycle['claim_response']['job']['input'];$config=new CDCA_C2_Config(['enabled'=>false,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'fixture','lease_secret'=>str_repeat('0',64),'models'=>$in['generation']['allowed_models']]);
$legacy=['evidence'=>['cves'=>['CVE-2026-12345'],'sources'=>[['references'=>['https://drupal.org/advisory']]]]];$target=['cve'=>'CVE-2026-12345','product'=>'VectorGate','vendor'=>null];
class C2_Robots_Throwing_HTTP extends CDCA_C2_Vendor_HTTP {public function __construct(private Throwable $failure){parent::__construct();}public function fetch(string $url): array {throw $this->failure;}}
foreach([[new CDCA_Error('robots_crawl_delay'),'ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET'],[new CDCA_Error('synthetic private detail'),'ENRICHMENT_SOURCE_ERROR'],[new RuntimeException('synthetic private detail'),'ENRICHMENT_INTERNAL_ERROR'],[new TypeError('synthetic private detail'),'ENRICHMENT_INTERNAL_ERROR']] as $idx=>[$e,$code]){$r=CDCA_C2_Enrichment::collect(1,$legacy,$target,$config,new C2_Robots_Throwing_HTTP($e));rbCheck('collector/typed-error-'.$idx,$r['payload']['errors'][0]['reason']===$code&&!str_contains(json_encode($r),'synthetic private detail')&&$r['payload']['sources']===[]);}
$r=CDCA_C2_Enrichment::collect(1,$legacy,['cve'=>'BAD','product'=>'VectorGate','vendor'=>null],$config);rbCheck('collector/outer-boundary',$r['payload']['errors'][0]['reason']==='EVIDENCE_INSUFFICIENT');
$root=sys_get_temp_dir().'/c2-robots-state-'.bin2hex(random_bytes(6));mkdir($root,0700);$path=$root.'/artifact';file_put_contents($path,'synthetic');$clock=1000;$state=new CDCA_C2_Enrichment_State($root,1,static function()use(&$clock){return $clock;});$r=$state->run('key',fn()=>['artifact'=>['path'=>$path,'sha256'=>hash_file('sha256',$path)],'has_sources'=>false,'errors'=>[['reason'=>'ROBOTS_UNREACHABLE','retry_after'=>600]]]);rbCheck('state/normal-retry-status',$r['status']==='retry_pending'&&$r['next_attempt']===1600);foreach(glob($root.'/{*,.[!.]*}',GLOB_BRACE) as $f){unlink($f);}rmdir($root);
// Operator CLI converts validation/config/unexpected exceptions into closed JSON statuses.
define('WP_CLI',true);$cliMode='denied';function cdca_stage(){global $cliMode;if($cliMode==='throw'){throw new RuntimeException('synthetic private detail');}return true;}function current_user_can($cap){global $cliMode;return $cliMode!=='denied';}
class C2_Robots_CLI_Halt extends RuntimeException {}
class WP_CLI {public static function add_command(...$args){}public static function log($line){echo $line;}public static function halt($status){throw new C2_Robots_CLI_Halt((string)$status);}}
require $p.'/includes/c2/cli.php';
foreach(['denied'=>'WORKER_FORBIDDEN','config'=>'CAPACITY_UNAVAILABLE','throw'=>'ENRICHMENT_INTERNAL_ERROR'] as $mode=>$code){$cliMode=$mode;ob_start();$halted=false;try{(new CDCA_C2_CLI())->enrich([],[]);}catch(C2_Robots_CLI_Halt $e){$halted=$e->getMessage()==='1';}$raw=ob_get_clean();$response=json_decode($raw,true);rbCheck('cli/normal-error-'.$mode,$halted&&$response['code']===$code&&!str_contains($raw,'synthetic private detail')&&!str_contains($raw,'Stack trace'));}
echo json_encode(['pass'=>count($checks),'total'=>count($checks),'shared_vectors'=>count($cases['cases']),'network_calls'=>0,'checks'=>$checks],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES),"\n";
