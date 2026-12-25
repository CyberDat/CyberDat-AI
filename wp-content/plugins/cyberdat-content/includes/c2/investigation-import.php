<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/investigation.php';
require_once __DIR__.'/investigation-publishers.php';
/**
 * The second stream of articles (owner 25.12): investigations a publisher of the owner's list published itself.
 * Off until the owner switches it on. Selection, reading and freezing are automatic; nothing is published here.
 * Same ledger as the vulnerability import: control row 2, jobs in c2_imports with research_item 0, every decision in c2_import_audit.
 */
class CDCA_C2_Investigation_HTTP extends CDCA_C2_Vendor_HTTP {
 /** Feeds are read by the vendor transport: HTTPS, robots.txt, public addresses, five seconds between requests, six requests, no cookies. */
 public function __construct(private array $publisher,?callable $admission=null){parent::__construct(self::hosts([$publisher]),$admission);}
 protected static function permittedHosts(): array {return self::hosts(CDCA_C2_Investigation_Publishers::all());}
 public static function hosts(array $publishers): array {$out=[];foreach($publishers as $p){foreach(['feed','article_prefix'] as $k){$out[]=(string)parse_url($p[$k],PHP_URL_HOST);}}return array_values(array_unique($out));}
 public static function allowed(string $url,array $publisher): bool {return $url===$publisher['feed']||str_starts_with($url,$publisher['article_prefix'])&&!preg_match('~[?#%\\\\]|/\.\.?(?:/|$)~',$url);}
 protected function policy(string $url): void {if(parse_url($url,PHP_URL_PATH)!=='/robots.txt'){CDCA_C2_Error::need(self::allowed($url,$this->publisher),'SOURCE_PATH_DENIED');}parent::policy($url);}
 /** A feed names itself application/rss+xml; for the checks of the body it is XML. */
 public static function feedType(string $type): string {return preg_replace('~^\s*application/(?:rss|atom)\+xml\b~i','application/xml',$type);}
 protected function send(string $url,array $p,string $ip,int $limit): array {$r=parent::send($url,$p,$ip,$limit);if($url===$this->publisher['feed']&&isset($r['headers']['content-type'])){$r['headers']['content-type']=self::feedType($r['headers']['content-type']);}return $r;}
}
final class CDCA_C2_Investigation_Import {
 private const CONTROL=2;
 private const FEED_INTERVAL=10800;
 private const PUBLISHERS_PER_RUN=2;
 private const PAGES_PER_RUN=2;
 public function __construct(public readonly CDCA_Store $s) {}
 private static function p(): array {return CDCA_C2_Investigation_Source::policy();}
 private static function need(bool $ok,string $code): void {CDCA_C2_Auto_Error::need($ok,$code);}

 // ---- the owner's list, changed by the owner only
 public function savePublishers(array $publishers,int $revision,string $actor): array {
  self::need(cdca_stage()&&current_user_can('manage_options'),'EDITOR_FORBIDDEN');$publishers=array_values(array_map([CDCA_C2_Investigation_Publishers::class,'entry'],$publishers));
  self::need(count($publishers)>=1&&count($publishers)<=self::p()['publisher_limit']&&count(array_unique(array_column($publishers,'id')))===count($publishers),'INVESTIGATION_PUBLISHER_INVALID');
  $old=CDCA_C2_Investigation_Publishers::setting();self::need($old['revision']===$revision,'INPUT_CHANGED');$new=['revision'=>$revision+1,'publishers'=>$publishers];self::need(update_option(CDCA_C2_Investigation_Publishers::OPTION,cdca_json($new),false)!==false,'DATABASE_UNAVAILABLE');
  $this->audit('','configure','PUBLISHERS_CHANGED',['before'=>array_column($old['publishers'],'id'),'after'=>array_column($publishers,'id'),'revision'=>$revision+1],$actor);return CDCA_C2_Investigation_Publishers::setting();
 }

 // ---- the switch
 public function control(bool $lock=false): array {
  $r=$this->s->db->get_row("SELECT * FROM {$this->s->p}c2_import_control WHERE id=".self::CONTROL.($lock?' FOR UPDATE':''),ARRAY_A);
  return $r?['enabled'=>(int)$r['enabled'],'daily_limit'=>(int)$r['daily_limit'],'revision'=>(int)$r['revision']]:['enabled'=>0,'daily_limit'=>self::p()['import']['daily_limit'],'revision'=>0];
 }
 public function configure(bool $enabled,int $limit,int $revision,string $actor): array {
  self::need(cdca_stage()&&current_user_can('manage_options'),'EDITOR_FORBIDDEN');self::need($limit>=1&&$limit<=6,'INVALID_SCHEMA');
  return $this->s->tx(function()use($enabled,$limit,$revision,$actor){$old=$this->control(true);self::need($old['revision']===$revision,'INPUT_CHANGED');$next=['enabled'=>(int)$enabled,'daily_limit'=>$limit,'summary_time'=>'08:00','revision'=>$revision+1,'updated'=>$this->s->now()];$t=$this->s->p.'c2_import_control';
   self::need(($revision===0?$this->s->db->insert($t,['id'=>self::CONTROL]+$next)!==false:$this->s->db->update($t,$next,['id'=>self::CONTROL,'revision'=>$revision])===1),'DATABASE_UNAVAILABLE');$this->audit('','configure','OWNER_CONFIGURATION',['stream'=>'investigations','before'=>$old,'after'=>$next],$actor);return $this->control();});
 }
 public function remaining(): int {$day=CDCA_C2_Auto_Policy::day($this->s->now());$used=(int)$this->s->db->get_var($this->s->db->prepare("SELECT COUNT(*) FROM {$this->s->p}c2_imports WHERE local_day=%s AND research_item=0",$day['date']));return max(0,$this->control()['daily_limit']-$used);}
 private function audit(string $url,string $decision,string $code,array $detail=[],string $actor='c2-investigations'): void {
  $detail=['stream'=>'investigations','policy'=>self::p()['policy']]+$detail;self::need($this->s->db->insert($this->s->p.'c2_import_audit',['research_item'=>0,'source_hash'=>$url===''?str_repeat('0',64):hash('sha256',$url),'decision'=>$decision,'code'=>$code,'detail'=>cdca_json($detail),'actor'=>$actor,'created'=>$this->s->now()])!==false,'DATABASE_UNAVAILABLE');
 }
 private function lastSeen(string $url,?string $code=null): ?array {$more=$code===null?'':$this->s->db->prepare(' AND code=%s',$code);return $this->s->db->get_row($this->s->db->prepare("SELECT decision,code,created FROM {$this->s->p}c2_import_audit WHERE research_item=0 AND source_hash=%s",hash('sha256',$url)).$more.' ORDER BY id DESC LIMIT 1',ARRAY_A)?:null;}

 // ---- is a job of this stream still good
 public static function registered(array $job): ?array {
  global $wpdb;if(!isset($wpdb)||(int)$job['research_item']!==0){return null;}$t=$wpdb->prefix.'cdca_c2_imports';if($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($t)))!==$t){return null;}
  $row=$wpdb->get_row($wpdb->prepare("SELECT source_hash,assessment FROM {$t} WHERE job_id=%d AND research_item=0",$job['id']),ARRAY_A);return $row&&hash_equals($row['source_hash'],$job['source_hash'])?(json_decode($row['assessment'],true)?:null):null;
 }
 /** The publisher is still in the owner's list; a frozen report does not change by itself. */
 public static function current(array $job): bool {$a=self::registered($job);return $a!==null&&($a['stream']??'')==='investigations'&&in_array($a['publisher']??'',array_column(CDCA_C2_Investigation_Publishers::all(),'id'),true);}

 // ---- one topic, one article
 /** The reason why this report would tell a story again: an article about its flaw, or an investigation of the same attack. */
 public function duplicate(array $item,array $publisher,array $blocks,int $exclude=0): ?string {
  $db=$this->s->db;$p=$this->s->p;$key=self::identity($item['url']);if($db->get_var($db->prepare("SELECT job_id FROM {$p}c2_imports WHERE identity_key=%s AND job_id<>%d LIMIT 1",$key,$exclude))){return 'DUPLICATE_INVESTIGATION';}
  $text=implode("\n",array_column($blocks,'text'));$names=CDCA_C2_Investigation_Source::names($item['title'],$publisher);$since=$this->s->now()-86400*self::p()['import']['duplicate_days'];$told=[];
  $rows=$db->get_results($db->prepare("SELECT j.id,j.brief,s.input_json FROM {$p}jobs j LEFT JOIN {$p}c2_jobs m ON m.job_id=j.id LEFT JOIN {$p}c2_snapshots s ON s.job_id=m.job_id AND s.revision=m.snapshot_revision WHERE j.is_test=0 AND j.id<>%d AND j.created>%d ORDER BY j.id DESC LIMIT 1000",$exclude,$since),ARRAY_A);self::need(!$db->last_error,'DATABASE_UNAVAILABLE');
  foreach($rows as $row){$in=$row['input_json']!==null?json_decode($row['input_json'],true):null;
   if(($in['brief']['schema']??'')!==CDCA_C2_Investigation::BRIEF){$told=array_merge($told,$in['brief']['covered_cves']??[],json_decode($row['brief'],true)['evidence']['cves']??[]);continue;}
   $s=$in['evidence_snapshot'];$other=implode("\n",array_column($s['sources'][0]['fragments'],'text'));
   foreach([[$names,$other],[$s['topic']['names'],$text]] as [$mine,$where]){foreach($mine as $n){if(substr_count($where,$n)>=3){return 'DUPLICATE_INVESTIGATION';}}}}
  foreach(array_unique(array_filter($told,'is_string')) as $cve){if(substr_count(strtoupper($text),strtoupper($cve))>=2){return 'DUPLICATE_VULNERABILITY_ARTICLE';}}return null;
 }
 public static function identity(string $url): string {return hash('sha256',CDCA_C2_Investigation::subjectKey($url));}

 // ---- freeze
 public static function build(array $job,array $item,array $publisher,array $blocks,CDCA_C2_Config $config,string $audit,int $now): stdClass {
  $time=static fn(int $t)=>gmdate('Y-m-d\TH:i:s\Z',$t);$target=['publisher_id'=>$publisher['id'],'url'=>$item['url']];$cves=CDCA_C2_Investigation_Source::cves(implode(' ',array_column($blocks,'text')).' '.$item['title']);sort($cves);$title=mb_substr($item['title'],0,300);
  $snapshot=CDCA_C2_JSON::object(['schema'=>CDCA_C2_Investigation::SNAPSHOT,'policy'=>self::p()['policy'],'facts_policy'=>'c2-facts/14','scope'=>['target'=>$target,'audit_sha256'=>$audit],
   'topic'=>['type'=>'investigation','publisher_id'=>$publisher['id'],'title'=>$title,'subject_key'=>CDCA_C2_Investigation::subjectKey($item['url']),'names'=>array_slice(CDCA_C2_Investigation_Source::names($title,$publisher),0,20),'mentioned_cves'=>$cves],
   'sources'=>[['id'=>'S1','role'=>'vendor_investigation','publisher'=>$publisher,'title'=>$title,'url'=>$item['url'],'published_at'=>$time($item['published']),'retrieved_at'=>$time($now),'content_truncated'=>false,'text_sha256'=>CDCA_C2_Investigation::textHash($blocks),'fragments'=>$blocks]],
   'story_support'=>['product'=>$title,'facts'=>new stdClass(),'attack_types'=>[],'approved_terms'=>[]]]);
  $brief=CDCA_C2_JSON::object(['schema'=>CDCA_C2_Investigation::BRIEF,'topic_type'=>'investigation','target'=>$target,'subject'=>$title,'language'=>'en','allowed_format'=>'news_story','document_revision'=>'7','gate'=>['generation_allowed'=>true,'scope_approved'=>true,'human_review_required'=>true]]);
  return CDCA_C2_JSON::object(['job_id'=>(int)$job['id'],'revision'=>(int)$job['revision'],'brief'=>$brief,'evidence_snapshot'=>$snapshot,'evidence_sha256'=>CDCA_C2_JSON::hash($snapshot),'generation'=>['allowed_models'=>$config->models(),'parameters'=>['num_ctx'=>16384,'temperature'=>0.3,'max_output_tokens'=>4096],'max_calls'=>32,'call_timeout_seconds'=>90,'total_generation_seconds'=>840,'stages'=>['plan','draft','verify']]]);
 }
 /** Creation and freeze in one transaction, never HTTP. */
 public function create(array $item,array $publisher,array $blocks,string $responseHash): int {
  self::need($this->s instanceof CDCA_C2_Store,'CAPACITY_UNAVAILABLE');$text=CDCA_C2_Investigation::textHash($blocks);$made=false;
  $original=cdca_json(['item'=>$item,'publisher'=>$publisher,'response_sha256'=>$responseHash,'blocks'=>$blocks]);$manifest=['policy'=>self::p()['policy'],'original_sha256'=>hash('sha256',$original),'publisher'=>$publisher['id'],'url'=>$item['url']];
  $source=['id'=>'S1','research_item_id'=>0,'source'=>'vendor-investigation','url'=>$item['url'],'title'=>$item['title'],'content'=>['level'=>'full_text','content_truncated'=>false]];
  $e=['subject'=>$item['title'],'research_item'=>0,'topic_id'=>self::identity($item['url']),'source_hash'=>$text,'sources'=>[$source],'fragments'=>[],'cves'=>[]];
  $id=$this->s->create($e,'news',false,'c2-investigations',function(int $id)use($item,$publisher,$blocks,$text,$original,$manifest,&$made){
   $c=$this->control(true);self::need($c['enabled']===1&&$this->remaining()>0,'IMPORT_DISABLED_OR_QUOTA');$twice=$this->duplicate($item,$publisher,$blocks,$id);self::need($twice===null,$twice??'');
   $assessment=['stream'=>'investigations','policy'=>self::p()['policy'],'assessment_mode'=>'automatic','decision'=>'article','publisher'=>$publisher['id'],'single_source'=>'own investigation of a listed publisher','url'=>$item['url'],'title'=>$item['title']];
   self::need($this->s->db->insert($this->s->p.'c2_imports',['job_id'=>$id,'research_item'=>0,'identity_key'=>self::identity($item['url']),'source_hash'=>$text,'created'=>$this->s->now(),'local_day'=>CDCA_C2_Auto_Policy::day($this->s->now())['date'],'assessment'=>cdca_json($assessment)])!==false,'DATABASE_UNAVAILABLE');
   $job=$this->s->read($id);$legacy=cdca_job_brief($job);$legacy['sufficiency']=['generation_allowed'=>true,'allowed_format'=>'news_brief','status'=>'sufficient','reasons'=>['Own investigation of a listed publisher, c2-investigation/1.']]+($legacy['sufficiency']??[]);$this->s->write($id,['brief'=>cdca_json($legacy)]);$this->s->transition($id,'queued',1,'c2-investigations');$job=$this->s->read($id);
   $input=self::build($job,$item,$publisher,$blocks,$this->s->config,CDCA_C2_JSON::hash(CDCA_C2_JSON::object($manifest)),$this->s->now());
   $this->s->freeze($id,$input,cdca_hash(cdca_job_brief($job)),'c2-investigations',false,['manifest'=>$manifest,'original_input_json'=>$original]);
   $this->audit($item['url'],'article','FROZEN',['job_id'=>$id,'assessment'=>$assessment]);$this->s->event($id,'auto_imported','queued','queued','c2-investigations');$made=true;
  });self::need($made,'DUPLICATE_EXISTING_JOB');return $id;
 }

 // ---- a pass
 /** $dry: read and judge, create nothing. Works while the switch is off, so the owner can look before switching on. */
 public function tick(bool $dry=false,?callable $http=null): array {
  $c=$this->control();if(!$dry&&$c['enabled']!==1){return ['enabled'=>false,'created'=>[],'scanned'=>0];}$out=['enabled'=>$c['enabled']===1,'dry_run'=>$dry,'created'=>[],'cards'=>[],'scanned'=>0,'errors'=>[]];if(!$dry&&$this->remaining()<=0){return $out;}
  $list=CDCA_C2_Investigation_Publishers::all();$at=[];foreach($list as $p){$at[$p['id']]=(int)($this->lastSeen($p['feed'],'FEED_READ')['created']??0);}usort($list,static fn($a,$b)=>$at[$a['id']]<=>$at[$b['id']]);$now=$this->s->now();$pages=0;
  foreach($dry?$list:array_slice($list,0,self::PUBLISHERS_PER_RUN) as $p){if(!$dry&&$at[$p['id']]+self::FEED_INTERVAL>$now){continue;}
   try{$client=$http!==null?$http($p):new CDCA_C2_Investigation_HTTP($p);$r=$client->fetch($p['feed']);if(!$dry){$this->audit($p['feed'],'pending','FEED_READ',['publisher'=>$p['id'],'error'=>$r['error']??null]);}if(isset($r['error'])){$out['errors'][]=['publisher'=>$p['id'],'code'=>$r['error']];continue;}
    $items=CDCA_C2_Investigation_Source::feed($r['body'],$p);usort($items,static fn($a,$b)=>$b['published']<=>$a['published']);
    foreach($items as $item){if($pages>=self::PAGES_PER_RUN*($dry?count($list):1)||!$dry&&$this->remaining()<=0){break;}
     $code=CDCA_C2_Investigation_Source::refusal($item,$p,null,$now);if($code==='OUT_OF_WINDOW'){continue;}if(!$dry&&$this->lastSeen($item['url'])!==null){continue;}
     if($code===null){++$pages;++$out['scanned'];$page=$client->fetch($item['url']);if(isset($page['error'])){$out['errors'][]=['publisher'=>$p['id'],'url'=>$item['url'],'code'=>$page['error']];if(in_array($page['error'],['CAPACITY_UNAVAILABLE','ENRICHMENT_BUDGET_EXCEEDED'],true)){break;}continue;}
      $blocks=CDCA_C2_Investigation_Source::blocks($page['body'],$item['title'],$p);$code=CDCA_C2_Investigation_Source::refusal($item,$p,$blocks,$now)??$this->duplicate($item,$p,$blocks);
      if($code===null&&!$dry){$out['created'][]=$this->create($item,$p,$blocks,hash('sha256',$page['body']));continue;}}
     $out['cards'][]=['publisher'=>$p['id'],'url'=>$item['url'],'title'=>$item['title'],'code'=>$code??'READY'];if(!$dry){$this->audit($item['url'],'card',(string)$code,['publisher'=>$p['id'],'title'=>$item['title'],'url'=>$item['url']]);}}
   }catch(Throwable $e){$code=CDCA_C2_Auto_Trace::code($e,'INVESTIGATION_IMPORT_FAILED');$out['errors'][]=['publisher'=>$p['id'],'code'=>$code];if(!$dry){$this->audit($p['feed'],'system_error',$code,['publisher'=>$p['id']]);}}}
  return $out;
 }
}
