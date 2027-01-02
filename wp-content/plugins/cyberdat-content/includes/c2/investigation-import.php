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
 protected static function permittedHosts(): array {return self::hosts(CDCA_C2_Investigation_Publishers::listed());}
 public static function hosts(array $publishers): array {$out=[];foreach($publishers as $p){foreach(['feed','article_prefix'] as $k){$out[]=(string)parse_url($p[$k],PHP_URL_HOST);}}return array_values(array_unique($out));}
 public static function allowed(string $url,array $publisher): bool {return $url===$publisher['feed']||str_starts_with($url,$publisher['article_prefix'])&&!preg_match('~[?#%\\\\]|/\.\.?(?:/|$)~',$url);}
 protected function policy(string $url): void {if(parse_url($url,PHP_URL_PATH)!=='/robots.txt'){CDCA_C2_Error::need(self::allowed($url,$this->publisher),'SOURCE_PATH_DENIED');}parent::policy($url);}
 /** A feed names itself application/rss+xml; for the checks of the body it is XML. */
 public static function feedType(string $type): string {return preg_replace('~^\s*application/(?:rss|atom)\+xml\b~i','application/xml',$type);}
 /** A feed larger than the limit of the transport (Elastic: nine megabytes, all articles in full): only its first part, the newest entries. The limit stays. */
 private bool $part=false;
 protected function moreHeaders(): array {return $this->part?['Range: bytes=0-1999999']:[];}
 public function firstPart(): array {$this->part=true;try{$r=$this->fetch($this->publisher['feed']);}finally{$this->part=false;}if(!isset($r['error'])){$r['body']=CDCA_C2_Investigation_Source::whole($r['body']);}return $r;}
 protected function send(string $url,array $p,string $ip,int $limit): array {$r=parent::send($url,$p,$ip,$limit);if($this->part&&($r['http']??0)===206){$r['http']=200;}if($url===$this->publisher['feed']&&isset($r['headers']['content-type'])){$r['headers']['content-type']=self::feedType($r['headers']['content-type']);}return $r;}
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
 public function savePublishers(array $publishers,int $revision,string $actor,array $off=[]): array {
  self::need(cdca_stage()&&current_user_can('manage_options'),'EDITOR_FORBIDDEN');$publishers=array_values(array_map([CDCA_C2_Investigation_Publishers::class,'entry'],$publishers));
  self::need(count($publishers)>=1&&count($publishers)<=self::p()['publisher_limit']&&count(array_unique(array_column($publishers,'id')))===count($publishers),'INVESTIGATION_PUBLISHER_INVALID');$off=array_values(array_intersect(array_column($publishers,'id'),$off));
  $old=CDCA_C2_Investigation_Publishers::setting();self::need($old['revision']===$revision,'INPUT_CHANGED');$new=['revision'=>$revision+1,'publishers'=>$publishers,'off'=>$off];self::need(update_option(CDCA_C2_Investigation_Publishers::OPTION,cdca_json($new),false)!==false,'DATABASE_UNAVAILABLE');
  $this->audit('','configure','PUBLISHERS_CHANGED',['before'=>array_column($old['publishers'],'id'),'after'=>array_column($publishers,'id'),'off_before'=>$old['off'],'off'=>$off,'revision'=>$revision+1],$actor);return CDCA_C2_Investigation_Publishers::setting();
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
 public static function current(array $job): bool {$a=self::registered($job);return $a!==null&&($a['stream']??'')==='investigations'&&in_array($a['publisher']??'',array_column(CDCA_C2_Investigation_Publishers::listed(),'id'),true);}

 // ---- one topic, one article
 /** The reason why this report would tell a story again: an article about its flaw, or an investigation of the same attack. */
 public function duplicate(array $item,array $publisher,array $blocks,int $exclude=0): ?string {
  $S='CDCA_C2_Investigation_Source';
  $db=$this->s->db;$p=$this->s->p;$key=self::identity($item['url']);if($db->get_var($db->prepare("SELECT job_id FROM {$p}c2_imports WHERE identity_key=%s AND job_id<>%d LIMIT 1",$key,$exclude))){return 'DUPLICATE_INVESTIGATION';}
  $text=implode("\n",array_column($blocks,'text'));$names=$S::central_names($item['title'],$blocks,$publisher);$since=$this->s->now()-86400*self::p()['import']['duplicate_days'];$told=[];
  $rows=$db->get_results($db->prepare("SELECT j.id,j.brief,s.input_json FROM {$p}jobs j LEFT JOIN {$p}c2_jobs m ON m.job_id=j.id LEFT JOIN {$p}c2_snapshots s ON s.job_id=m.job_id AND s.revision=m.snapshot_revision WHERE j.is_test=0 AND j.id<>%d AND j.created>%d ORDER BY j.id DESC LIMIT 1000",$exclude,$since),ARRAY_A);self::need(!$db->last_error,'DATABASE_UNAVAILABLE');
  foreach($rows as $row){$in=$row['input_json']!==null?json_decode($row['input_json'],true):null;
   if(($in['brief']['schema']??'')!==CDCA_C2_Investigation::BRIEF){$told=array_merge($told,$in['brief']['covered_cves']??[],json_decode($row['brief'],true)['evidence']['cves']??[]);continue;}
   $s=json_decode(json_encode($in['evidence_snapshot']['sources'][0]),true);if($S::same_attack($names,$S::central_names($s['title'],$s['fragments'],$s['publisher']))){return 'DUPLICATE_INVESTIGATION';}}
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
  return CDCA_C2_JSON::object(['job_id'=>(int)$job['id'],'revision'=>(int)$job['revision'],'brief'=>$brief,'evidence_snapshot'=>$snapshot,'evidence_sha256'=>CDCA_C2_JSON::hash($snapshot),'generation'=>['allowed_models'=>$config->models(),'parameters'=>['num_ctx'=>16384,'temperature'=>0.3,'max_output_tokens'=>4096],'max_calls'=>60,'call_timeout_seconds'=>90,'total_generation_seconds'=>840,'stages'=>['plan','draft','verify']]]);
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
   $job=$this->s->read($id);$legacy=cdca_job_brief($job);$legacy['sufficiency']=['generation_allowed'=>true,'allowed_format'=>'news_brief','status'=>'sufficient','reasons'=>['Own investigation of a listed publisher, c2-investigation/2.']]+($legacy['sufficiency']??[]);$this->s->write($id,['brief'=>cdca_json($legacy)]);$this->s->transition($id,'queued',1,'c2-investigations');$job=$this->s->read($id);
   $input=self::build($job,$item,$publisher,$blocks,$this->s->config,CDCA_C2_JSON::hash(CDCA_C2_JSON::object($manifest)),$this->s->now());
   $this->s->freeze($id,$input,cdca_hash(cdca_job_brief($job)),'c2-investigations',false,['manifest'=>$manifest,'original_input_json'=>$original]);
   $this->audit($item['url'],'article','FROZEN',['job_id'=>$id,'assessment'=>$assessment]);$this->s->event($id,'auto_imported','queued','queued','c2-investigations');$made=true;
  });self::need($made,'DUPLICATE_EXISTING_JOB');return $id;
 }

 // ---- a pass
 /** Posts that were read and found good, and not yet told or refused since: newest first. */
 private function waiting(): array {
  $t=$this->s->p.'c2_import_audit';$rows=$this->s->db->get_results($this->s->db->prepare("SELECT a.detail,a.created FROM {$t} a WHERE a.research_item=0 AND a.code='WAITING' AND a.created>%d AND NOT EXISTS (SELECT 1 FROM {$t} b WHERE b.research_item=0 AND b.source_hash=a.source_hash AND b.id>a.id) ORDER BY a.id DESC LIMIT 200",$this->s->now()-86400*self::p()['import']['candidate_age_days']),ARRAY_A);self::need(!$this->s->db->last_error,'DATABASE_UNAVAILABLE');
  $out=array_map(static fn($r)=>json_decode($r['detail'],true)+['since'=>(int)$r['created']],$rows);usort($out,static fn($a,$b)=>$b['published']<=>$a['published']?:strcmp($a['url'],$b['url']));return $out;
 }
 /** Of several reports on one attack the one that tells more of what happened; of two alike the newer one. */
 public static function better(array $mine,array $others): ?string {
  foreach($others as $o){if($o['url']!==$mine['url']&&CDCA_C2_Investigation_Source::same_attack($mine['central'],$o['central'])&&[$o['deeds'],$o['published'],$o['url']]>[$mine['deeds'],$mine['published'],$mine['url']]){return $o['url'];}}return null;
 }
 /** Entries of a feed that nobody looked at yet. A sitemap has no titles; one without times of change is only noted at the first read, new addresses come later. */
 private function open(array $items,array $publisher,bool $dry): array {
  $now=$this->s->now();$old=$now-86400*self::p()['import']['candidate_age_days'];$last=$this->lastRead($publisher['feed']);$known=array_flip($last['known']??[]);$out=[];
  foreach($items as $i){if($i['published']===0){if(($i['changed']??0)>0?$i['changed']<$old:$last===null||isset($known[self::short($i['url'])])){continue;}}elseif(CDCA_C2_Investigation_Source::refusal($i,$publisher,null,$now)==='OUT_OF_WINDOW'){continue;}
   if($dry||$this->lastSeen($i['url'])===null){$out[]=$i;}}
  usort($out,static fn($a,$b)=>max($b['published'],$b['changed']??0)<=>max($a['published'],$a['changed']??0));return $out;
 }
 private static function short(string $url): string {return substr(hash('sha256',$url),0,12);}
 private function lastRead(string $feed): ?array {$d=$this->s->db->get_var($this->s->db->prepare("SELECT detail FROM {$this->s->p}c2_import_audit WHERE research_item=0 AND source_hash=%s AND code='FEED_READ' ORDER BY id DESC LIMIT 1",hash('sha256',$feed)));return $d===null?null:(json_decode($d,true)?:null);}
 private function client(array $p,?callable $http): object {return $http!==null?$http($p):new CDCA_C2_Investigation_HTTP($p);}
 /** The page of one entry: [item with title and time, blocks, response hash, reason against it or null]. */
 private function read(object $client,array $i,array $p): array {
  $S='CDCA_C2_Investigation_Source';$now=$this->s->now();$page=$client->fetch($i['url']);if(isset($page['error'])){return [$i,[],'',null,$page['error']];}
  if($i['published']===0){$m=$S::page($page['body']);if($m===null){return [$i,[],'','NO_DATE_ON_PAGE',null];}$i=$m+$i;}unset($i['changed']);
  $code=$S::refusal($i,$p,null,$now);$blocks=$code===null?$S::blocks($page['body'],$i['title'],$p):[];return [$i,$blocks,hash('sha256',$page['body']),$code??$S::refusal($i,$p,$blocks,$now)??$this->duplicate($i,$p,$blocks),null];
 }
 /** $dry: read and judge, create nothing. Works while the switch is off, so the owner can look before switching on. */
 public function tick(bool $dry=false,?callable $http=null): array {
  $S='CDCA_C2_Investigation_Source';$c=$this->control();if(!$dry&&$c['enabled']!==1){return ['enabled'=>false,'created'=>[],'scanned'=>0];}$out=['enabled'=>$c['enabled']===1,'dry_run'=>$dry,'created'=>[],'cards'=>[],'scanned'=>0,'errors'=>[]];if(!$dry&&$this->remaining()<=0){return $out;}
  $list=CDCA_C2_Investigation_Publishers::all();$byId=array_column($list,null,'id');$at=[];foreach($list as $p){$at[$p['id']]=(int)($this->lastSeen($p['feed'],'FEED_READ')['created']??0);}usort($list,static fn($a,$b)=>$at[$a['id']]<=>$at[$b['id']]);$now=$this->s->now();$pages=0;$most=self::PAGES_PER_RUN*($dry?count($list):1);$good=[];
  $card=function(array $p,array $i,string $code,array $more=[])use(&$out,$dry):void {$out['cards'][]=['publisher'=>$p['id'],'url'=>$i['url'],'title'=>$i['title'],'code'=>$code];if(!$dry){$this->audit($i['url'],$code==='WAITING'?'pending':'card',$code,['publisher'=>$p['id'],'title'=>$i['title'],'url'=>$i['url'],'published'=>$i['published']]+$more);}};
  foreach($dry?$list:array_slice($list,0,self::PUBLISHERS_PER_RUN) as $p){if(!$dry&&$at[$p['id']]+self::FEED_INTERVAL>$now){continue;}
   try{$client=$this->client($p,$http);$r=$client->fetch($p['feed']);if(($r['error']??'')==='RESPONSE_TOO_LARGE'&&$client instanceof CDCA_C2_Investigation_HTTP){$r=$client->firstPart();}
    if(isset($r['error'])){if(!$dry){$this->audit($p['feed'],'pending','FEED_READ',['publisher'=>$p['id'],'error'=>$r['error'],'left'=>0]+($this->lastRead($p['feed'])??[]));}$out['errors'][]=['publisher'=>$p['id'],'code'=>$r['error']];continue;}
    $items=$S::feed($r['body'],$p);$open=$this->open($items,$p,$dry);$plain=array_filter($items,static fn($i)=>$i['published']===0&&!($i['changed']??0));
    $new=array_values(array_filter($open,static fn($i)=>$i['published']===0||$S::refusal($i,$p,null,$now)===null));if(!$dry){$this->audit($p['feed'],'pending','FEED_READ',['publisher'=>$p['id'],'left'=>max(0,count($new)-($most-$pages))]+($plain?['known'=>array_slice(array_values(array_diff(array_map(static fn($i)=>self::short($i['url']),$plain),array_map(static fn($i)=>self::short($i['url']),$open))),0,3000)]:[]));}
    foreach($open as $item){
     if($item['published']!==0&&($code=$S::refusal($item,$p,null,$now))!==null){$card($p,$item,$code);continue;}if($pages>=$most){continue;}++$pages;++$out['scanned'];
     [$item,$blocks,$hash,$code,$error]=$this->read($client,$item,$p);if($error!==null){$out['errors'][]=['publisher'=>$p['id'],'url'=>$item['url'],'code'=>$error];if(in_array($error,['CAPACITY_UNAVAILABLE','ENRICHMENT_BUDGET_EXCEEDED'],true)){break;}continue;}
     if($code!==null){$card($p,$item,$code);continue;}$more=['central'=>$S::central_names($item['title'],$blocks,$p),'deeds'=>$S::story($blocks,$p)['deeds']];$good[]=$item+$more;if(!$dry){$card($p,$item,'WAITING',$more);}}
   }catch(Throwable $e){$code=CDCA_C2_Auto_Trace::code($e,'INVESTIGATION_IMPORT_FAILED');$out['errors'][]=['publisher'=>$p['id'],'code'=>$code];if(!$dry){$this->audit($p['feed'],'system_error',$code,['publisher'=>$p['id']]);}}}
  if($dry){foreach($good as $g){$other=self::better($g,$good);$out['cards'][]=['publisher'=>$g['publisher'],'url'=>$g['url'],'title'=>$g['title'],'code'=>$other===null?'READY':'SIMILAR_REPORT_TELLS_MORE'];}return $out;}
  // tell: a report waits until every feed was read to its end, or for some hours, so that a better one on the same attack can come first
  $left=0;foreach($byId as $p){$left+=(int)($this->lastRead($p['feed'])['left']??1);}$wait=$this->waiting();$made=0;
  foreach($wait as $g){if($made>=self::PAGES_PER_RUN||$this->remaining()<=0){break;}if($left>0&&$g['since']>$now-3600*self::p()['import']['settle_hours']){continue;}
   $p=$byId[$g['publisher']]??null;if($p===null){continue;}$item=['publisher'=>$g['publisher'],'title'=>$g['title'],'url'=>$g['url'],'published'=>$g['published']];
   if(($other=self::better($g,$wait))!==null){$card($p,$item,'SIMILAR_REPORT_TELLS_MORE',['better'=>$other]);continue;}
   ++$made;try{[$item,$blocks,$hash,$code,$error]=$this->read($this->client($p,$http),$item,$p);if($error!==null){$out['errors'][]=['publisher'=>$p['id'],'url'=>$item['url'],'code'=>$error];continue;}
    if($code!==null){$card($p,$item,$code);continue;}$out['created'][]=$this->create($item,$p,$blocks,$hash);
   }catch(Throwable $e){$code=CDCA_C2_Auto_Trace::code($e,'INVESTIGATION_IMPORT_FAILED');$out['errors'][]=['publisher'=>$p['id'],'code'=>$code];$this->audit($p['feed'],'system_error',$code,['publisher'=>$p['id'],'url'=>$g['url']]);}}
  return $out;
 }
}
