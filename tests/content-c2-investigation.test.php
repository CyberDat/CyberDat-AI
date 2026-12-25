<?php
/** c2-investigation/1 from the feed to the draft on synthetic data: owner's list and switch, one own source, selection, freeze, claim, draft, page. No network. */
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('ARRAY_A','ARRAY_A');define('CDCA_C2_ISOLATED_TEST',true);
require __DIR__.'/lib/content-c2-isolated-db.php';$p=__DIR__.'/../wp-content/plugins/cyberdat-content';require $p.'/includes/contracts.php';require $p.'/includes/evidence.php';require $p.'/includes/store.php';
$GLOBALS['options']=[];$GLOBALS['is_admin']=true;$GLOBALS['uuid_counter']=1000;
function cdca_stage(){return true;}function current_user_can($cap){return $GLOBALS['is_admin'];}function get_current_user_id(){return 1;}function cdca_job_brief($j){return json_decode($j['brief'],true);}
function admin_url($p=''){return 'https://staging.cyberdat.eu/wp-admin/'.$p;}function esc_html($v){return htmlspecialchars((string)$v,ENT_QUOTES);}function esc_attr($v){return esc_html($v);}function esc_url($v){return esc_html($v);}function wp_nonce_field($a){echo '<input type="hidden" name="_wpnonce" value="'.$a.'">';}function submit_button($t){echo '<button>'.$t.'</button>';}function wp_verify_nonce($n,$a){return $n===$a?1:false;}
function apply_filters($name,$value,...$more){return $value;}
function get_option($k,$d=false){return $GLOBALS['options'][$k]??$d;}function update_option($k,$v,$auto=null){$GLOBALS['options'][$k]=$v;return true;}
require $p.'/includes/research.php';
foreach(['error','json','unicode','schema','facts','config','snapshot','vendor','vendor-http','article-context','context31','article31','input31','image','story','editorial-data','story-input','input','result','store','api','auto-import','investigation-import','investigation-admin'] as $m){require_once $p.'/includes/c2/'.$m.'.php';}
require_once $p.'/includes/article-render.php';
$F=__DIR__.'/fixtures/content-c2-investigation/';$example=json_decode(file_get_contents($F.'example.json'));$publisher=json_decode(file_get_contents($F.'publisher.json'),true);$checks=[];
function ok($id,$yes){global $checks;if(!$yes){throw new RuntimeException('FAIL '.$id);}$checks[]=$id;}
function refused(callable $f): string {try{$f();}catch(Throwable $e){return $e->getMessage();}return 'PASS';}
$copy=static fn($v)=>unserialize(serialize($v));

// ---- the owner's list
$now=strtotime('2026-10-16T12:00:00Z');$db=new C2_Test_DB();$db->prefix='c2inv_';$GLOBALS['wpdb']=$db;$prefix=$db->prefix.'cdca_';$uuid=static fn()=>'00000000-0000-4000-8000-'.str_pad((string)++$GLOBALS['uuid_counter'],12,'0',STR_PAD_LEFT);
$tables=['jobs','versions','events','agents','c2_workers','c2_keys','c2_control','c2_jobs','c2_snapshots','c2_attempts','c2_receipts','c2_variants','c2_import_control','c2_imports','c2_import_audit','c2_import_summaries','identity_registry','identity_events','identity_cases','c2_import_members'];foreach($tables as $t){$db->query('DROP TABLE IF EXISTS '.$prefix.$t);}
foreach(array_merge(CDCA_Store::schemas($prefix,$db->get_charset_collate()),CDCA_C2_Store::c2Schemas($prefix,$db->get_charset_collate()),CDCA_C2_Auto_Import::schemas($prefix,$db->get_charset_collate())) as $ddl){if($db->query($ddl)===false){throw new RuntimeException('fixture DDL '.$db->last_error);}}
$db->insert($prefix.'c2_control',['id'=>1,'mode'=>'running','revision'=>1,'updated'=>$now]);$db->insert($prefix.'c2_import_control',['id'=>1,'enabled'=>0,'daily_limit'=>6,'summary_time'=>'08:00','revision'=>1,'updated'=>$now]);
$cfg=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'c2-fixture-basic','lease_secret'=>str_repeat('0',64),'models'=>array_map(static fn($m)=>(array)$m,$example->input->generation->allowed_models)]);
$schema=CDCA_C2_Schema::group();$s=new CDCA_C2_Store($cfg,$schema,new CDCA_C2_Facts($schema->caps()),$db,$prefix,static function()use(&$now){return $now;},null,$uuid);$import=new CDCA_C2_Investigation_Import($s);
class FixtureHTTP {public static int $calls=0;public static array $broken=[];public function __construct(private array $p){}public function fetch(string $url): array {global $F;++self::$calls;if(isset(self::$broken[$url])){return ['error'=>self::$broken[$url]];}if($url===$this->p['feed']){return ['body'=>file_get_contents($F.'feed.xml')];}if($url==='https://reports.fernwood-labs.org/2026/paper-lantern-ledgerdesk/'){return ['body'=>file_get_contents($F.'report.html')];}return ['error'=>'HTTP_ERROR'];}}
$http=static fn($p)=>new FixtureHTTP($p);
ok('five-publishers-by-default',array_column(CDCA_C2_Investigation_Publishers::all(),'id')===['microsoft','cisco-talos','unit-42','google-threat-intelligence','crowdstrike']);
ok('off-by-default',$import->control()===['enabled'=>0,'daily_limit'=>2,'revision'=>0]&&$import->tick(false,$http)===['enabled'=>false,'created'=>[],'scanned'=>0]&&FixtureHTTP::$calls===0);
$bad=static fn(array $x)=>refused(static fn()=>$import->savePublishers([array_replace($publisher,$x)],0,'user:1'));
foreach(['http://reports.fernwood-labs.org/feed/','https://reports.fernwood-labs.org/feed/?a=1','https://127.0.0.1/feed/','https://localhost/feed/','https://files.internal/feed/'] as $i=>$url){ok('address-refused-'.$i,$bad(['feed'=>$url])==='INVESTIGATION_PUBLISHER_INVALID');}
ok('prefix-needs-a-slash',$bad(['article_prefix'=>'https://reports.fernwood-labs.org/2026'])==='INVESTIGATION_PUBLISHER_INVALID');ok('markup-refused',$bad(['voices'=>['Fernwood Labs','<b>x</b>']])==='INVESTIGATION_PUBLISHER_INVALID');
$GLOBALS['is_admin']=false;ok('only-an-administrator',$bad([])==='EDITOR_FORBIDDEN'&&refused(static fn()=>$import->configure(true,2,0,'user:9'))==='EDITOR_FORBIDDEN');$GLOBALS['is_admin']=true;
$set=$import->savePublishers([$publisher],0,'user:1');ok('list-saved-with-revision',$set['revision']===1&&$set['publishers']===[$publisher]&&refused(static fn()=>$import->savePublishers([$publisher],0,'user:1'))==='INPUT_CHANGED');
ok('hosts-of-the-list-only',CDCA_C2_Investigation_HTTP::hosts([$publisher])===['reports.fernwood-labs.org']&&CDCA_C2_Investigation_HTTP::allowed($publisher['feed'],$publisher)&&!CDCA_C2_Investigation_HTTP::allowed('https://reports.fernwood-labs.org/x/?a=1',$publisher)&&!CDCA_C2_Investigation_HTTP::allowed('https://other.fernwood-labs.org/x/',$publisher));

// ---- the transport: robots.txt first, a feed that calls itself RSS, nothing outside the feed and the article address
class WireHTTP extends CDCA_C2_Investigation_HTTP {public array $asked=[];public string $robots="User-agent: *\nDisallow: /private/\n";private float $clock=0;
 protected function now(): float {return $this->clock;}protected function wait(float $s): void {$this->clock+=$s;}protected function resolve(string $host): array {return ['203.0.114.7'];}
 protected function send(string $url,array $p,string $ip,int $limit): array {global $F;$this->asked[]=$url;$path=$p['path'];$r=['http'=>200,'headers'=>['content-type'=>$path==='/robots.txt'?'text/plain':($path==='/feed/'?'application/rss+xml; charset=UTF-8':'text/html')],'body'=>$path==='/robots.txt'?$this->robots:file_get_contents($F.($path==='/feed/'?'feed.xml':'report.html'))];
  if($path==='/feed/'){$r['headers']['content-type']=self::feedType($r['headers']['content-type']);}return $r;}}
$wire=new WireHTTP($publisher);$feed=$wire->fetch($publisher['feed']);$page=$wire->fetch('https://reports.fernwood-labs.org/2026/paper-lantern-ledgerdesk/');
ok('robots-first-then-feed-and-page',$wire->asked===['https://reports.fernwood-labs.org/robots.txt','https://reports.fernwood-labs.org/feed/','https://reports.fernwood-labs.org/2026/paper-lantern-ledgerdesk/']&&count(CDCA_C2_Investigation_Source::feed($feed['body'],$publisher))===4&&str_contains($page['body'],'PAPER LANTERN'));
ok('robots-deny',($wire->fetch('https://reports.fernwood-labs.org/private/x/')['error']??'')==='ROBOTS_DENIED');ok('another-host',refused(static fn()=>$wire->fetch('https://elsewhere.fernwood-labs.org/2026/note/'))==='EVIDENCE_INSUFFICIENT');
$narrow=new WireHTTP(array_replace($publisher,['article_prefix'=>'https://reports.fernwood-labs.org/2026/']));ok('another-path',refused(static fn()=>$narrow->fetch('https://reports.fernwood-labs.org/2025/bakery/'))==='SOURCE_PATH_DENIED');

// ---- a look before the switch: everything is read, nothing is made
$dry=$import->tick(true,$http);$codes=array_column($dry['cards'],'code','title');
ok('dry-run-while-off',$dry['enabled']===false&&$dry['created']===[]&&$codes['PAPER LANTERN turns the LedgerDesk updater against small accounting offices']==='READY'&&$codes['Fernwood Labs named a leader in a very good report']==='TITLE_NOT_AN_INVESTIGATION'&&$codes['Weekly roundup: ten things we read']==='TITLE_NOT_AN_INVESTIGATION'&&count($codes)===3);
ok('dry-run-writes-no-job',(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}jobs")===0);

// ---- switched on: one job, frozen, from one own source
ok('owner-switch',$import->configure(true,1,0,'user:1')===['enabled'=>1,'daily_limit'=>1,'revision'=>1]);$run=$import->tick(false,$http);$id=$run['created'][0]??0;
if($id<1){throw new RuntimeException(json_encode($run));}$job=$s->read($id);$input=json_decode($db->get_var("SELECT input_json FROM {$prefix}c2_snapshots WHERE job_id=$id"));
ok('one-draft-task-frozen',count($run['created'])===1&&$job['status']==='queued'&&$input->brief->schema===CDCA_C2_Investigation::BRIEF&&count($input->evidence_snapshot->sources)===1&&$input->evidence_snapshot->topic->type==='investigation');
ok('no-cve-no-kev-no-versions',!isset($input->brief->covered_cves)&&$input->evidence_snapshot->topic->mentioned_cves===[]&&!isset($input->evidence_snapshot->bulletin_group)&&get_object_vars($input->evidence_snapshot->story_support->facts)===[]);
ok('only-the-report',$input->evidence_snapshot->sources[0]->fragments[0]->text!==''&&!array_filter($input->evidence_snapshot->sources[0]->fragments,static fn($b)=>preg_match('/Share this|Home|letter of the laboratory|does not exist outside|addresses belong|upd\.exe/',$b->text)));
ok('same-report-as-the-example',CDCA_C2_JSON::canonical($input->evidence_snapshot->sources[0]->fragments)===CDCA_C2_JSON::canonical($example->input->evidence_snapshot->sources[0]->fragments));
ok('limit-and-other-stream-apart',$import->remaining()===0&&(new CDCA_C2_Auto_Import($s))->remaining()===6);ok('fresh-while-listed',cdca_research_current($job)===true);
ok('decision-recorded',$db->get_var("SELECT code FROM {$prefix}c2_import_audit WHERE decision='article'")==='FROZEN');
$now+=86400*2;$again=$import->tick(false,$http);ok('never-twice',$again['created']===[]&&(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}jobs")===1);
$blocks=json_decode(json_encode($input->evidence_snapshot->sources[0]->fragments),true);$item=['publisher'=>'fernwood-labs','title'=>'LedgerDesk after the attack','url'=>'https://reports.fernwood-labs.org/2026/second/','published'=>$now];
ok('same-attack-in-another-report',$import->duplicate($item,$publisher,$blocks)==='DUPLICATE_INVESTIGATION');
$other=[['id'=>'B1','kind'=>'p','heading'=>'','text'=>'The attackers used CVE-2026-90001 and later CVE-2026-90001 again.']];$plain=['title'=>'A quiet break-in']+$item;ok('other-topic-is-free',$import->duplicate($plain,$publisher,$other)===null);
$db->insert($prefix.'jobs',['job_key'=>hash('sha256','kev'),'topic_id'=>hash('sha256','kev'),'source_hash'=>hash('sha256','kev'),'brief'=>json_encode(['evidence'=>['cves'=>['CVE-2026-90001']]]),'template'=>'news','status'=>'approved','is_test'=>0,'created'=>$now,'updated'=>$now]);
ok('no-second-story-about-a-told-flaw',$import->duplicate($plain,$publisher,$other)==='DUPLICATE_VULNERABILITY_ARTICLE');$db->query("DELETE FROM {$prefix}jobs WHERE status='approved'");

// ---- the selection has no gaps
$S='CDCA_C2_Investigation_Source';$real=['publisher'=>'fernwood-labs','title'=>'PAPER LANTERN turns the LedgerDesk updater against small accounting offices','url'=>'https://reports.fernwood-labs.org/2026/paper-lantern-ledgerdesk/','published'=>strtotime('2026-10-15T08:00:00Z')];$at=strtotime('2026-10-16T12:00:00Z');
$with=static fn(callable $f)=>array_map(static fn($b)=>['text'=>$f($b['text'])]+$b,$blocks);
ok('own-investigation-passes',$S::refusal($real,$publisher,$blocks,$at)===null);ok('told-by-others',$S::refusal($real,$publisher,$with(static fn($t)=>preg_replace('/\b(?:We|we|Fernwood Labs)\b/','The company',$t)),$at)==='NOT_OWN_INVESTIGATION');
ok('about-a-flaw',$S::refusal(['title'=>'Offices hit through CVE-2026-90002']+$real,$publisher,$blocks,$at)==='TITLE_NOT_AN_INVESTIGATION'&&$S::refusal($real,$publisher,$with(static fn($t)=>str_replace('PAPER LANTERN signed in','CVE-2026-90002 CVE-2026-90002 CVE-2026-90002 let PAPER LANTERN sign in',$t)),$at)==='VULNERABILITY_TOPIC');
ok('without-a-date',$S::refusal($real,$publisher,$with(static fn($t)=>preg_replace('/\bOctober\b|2026/','then',$t)),$at)==='NO_EVENT_DATE');ok('too-little',$S::refusal($real,$publisher,array_slice($blocks,0,3),$at)==='TOO_LITTLE_TEXT');
ok('a-feed-with-entities-is-refused',refused(static fn()=>$S::feed('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><rss/>',$publisher))==='EVIDENCE_INSUFFICIENT');

// ---- claim: only a worker that says so
$key=$uuid();$token=hash('sha256','synthetic-story-worker');$s->operatorIssue('story-worker',$key,hash('sha256',$token),'isolated-test');$api=new CDCA_C2_API($s);
$headers=['x-cyberdat-worker-id'=>'story-worker','x-cyberdat-key-id'=>$key,'x-cyberdat-worker-token'=>$token,'content-type'=>'application/json','accept'=>'application/json','accept-encoding'=>'identity','x-cyberdat-protocol'=>'2.5'];
$ask=static function(string $action,$body)use($api,$headers,$db,$prefix){$db->query("UPDATE {$prefix}agents SET requests=0");/* the rate limit has tests of its own */return $api->handle($action,CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($body)),$headers,['tls'=>true,'origin'=>'https://staging.cyberdat.eu','path'=>'/wp-json/cyberdat-content/v2/'.$action,'query'=>'','method'=>'POST','basic_user'=>'c2-fixture-basic']);};
$claim=static fn(?array $ext)=>$ask('claim',['schema'=>'cyberdat-content-claim-request/2.5','protocol'=>'2.5','request_id'=>$uuid(),'claim_id'=>$uuid(),'worker_version'=>'synthetic-worker-1','capabilities'=>['protocols'=>['2.5'],'facts_policies'=>['c2-facts/14'],'models'=>['gemma4:31b','qwen3.8:27b'],'context_revisions'=>['c2-context/2'],'document_revisions'=>['6'],'illustrations_policies'=>['c2-illustrations/1']]+($ext===null?[]:['extensions'=>$ext])]);
$none=$claim(null);ok('old-worker-never-gets-one',$none['status']===200&&$none['body']->job===null);$none=$claim(['group_cve_facts']);ok('worker-of-release-7-neither',$none['status']===200&&$none['body']->job===null);
$got=$claim(['group_cve_facts','vendor_investigation']);if($got['status']!==200||$got['body']->job===null){throw new RuntimeException('claim '.json_encode($got['body']));}$lease=$got['body']->job;
ok('worker-with-the-extension-gets-it',$lease->input->brief->schema===CDCA_C2_Investigation::BRIEF&&(int)$s->read($id)['attempts']===1);$who=['job_id'=>$id,'lease_id'=>$lease->lease->lease_id,'lease_token'=>$lease->lease->lease_token,'attempt'=>1,'input_sha256'=>$lease->input_sha256];

// ---- the draft of the synthetic example
$result=static function()use($example,$copy,$lease,&$now){$r=$copy($example->result);$r->input_sha256=$lease->input_sha256;$r->evidence_sha256=$lease->input->evidence_sha256;$took=(int)ceil($r->provenance->duration_ms/1000);$r->provenance->completed_at=gmdate('Y-m-d\TH:i:s\Z',$now);$r->provenance->started_at=gmdate('Y-m-d\TH:i:s\Z',$now-$took);return $r;};
$send=static fn(string $action,$r)=>$ask($action,['schema'=>'cyberdat-content-'.$action.'-request/2.5','protocol'=>'2.5','request_id'=>$uuid(),'identity'=>$who,'submission_id'=>$uuid(),'result'=>$r]);
$wrong=static function(callable $change)use($result,$send){$r=$result();$change($r->document,$r);$a=$send('validate',$r);return $a['status']===200?'PASS':$a['body']->error->code;};
ok('example-passes',$wrong(static function(){})==='PASS');
$say=static fn(string $section,int $i,string $text)=>static function($d)use($section,$i,$text){$d->{$section}[$i]->text=$text;};
$add=static fn(string $text,array $facts)=>static function($d)use($text,$facts){$last=count($d->how_attack_works)-1;$old=preg_replace('/ \[1\]$/','',$d->how_attack_works[$last]->text);$n=count(CDCA_C2_Investigation::sentences($old));$d->how_attack_works[$last]->text=$old.' '.$text.' [1]';$d->attributions[]=(object)['field'=>'/how_attack_works/'.$last.'/text','sentence'=>$n,'fact_ids'=>$facts];};
$fact=static function(string $part)use($example):array {foreach($example->result->document->facts as $f){if(str_contains(CDCA_C2_Investigation::factText($f),$part)){return [$f->id];}}throw new RuntimeException('no fact '.$part);};
foreach([['target-is-no-loot','The attackers stole the payroll lists of the offices.','Payroll lists','TARGET_AS_STOLEN'],['loot-is-loot','They stole 86 address books from the offices.','86 address books','PASS'],['other-number','They stole 87 address books from the offices.','86 address books','NUMBER_NOT_IN_FACTS'],
 ['number-of-something-else','About 340 people received the changed file.','340 accounting offices','NUMBER_OF_SOMETHING_ELSE'],['rounded','They reached 340 offices with the changed file.','340 accounting offices','NUMBER_ROUNDED'],
 ['conclusion-stronger','PAPER LANTERN is a group of former call center employees, says Fernwood Labs.','low confidence','CERTAINTY_CHANGED'],['conclusion-weaker','They may have stolen 86 address books from the offices.','86 address books','CERTAINTY_CHANGED'],
 ['foreign-name','They stole 86 address books and sent them to Borland.','86 address books','UNKNOWN_NAME'],['our-voice','We saw that they stole 86 address books.','86 address books','OUR_VOICE'],['invented-motive','They stole 86 address books for espionage.','86 address books','CLAIM_UNSUPPORTED'],['file-name','They hid the program in upd.exe on the computer.','40 minutes','CODE_NAME_IN_PROSE'],
 ['copied','The program waited for 40 minutes after the start of the computer before it did anything.','40 minutes','SOURCE_COPIED']] as [$name,$text,$part,$code]){$c=$wrong($add($text,$fact($part)));if($c!==$code){throw new RuntimeException($name.' '.$c);}ok($name,true);}
ok('date-is-mandatory',$wrong(static function($d){$d->investigation->event='from May 2026';})==='EVENT_DATE_MISSING'&&$wrong($say('what_happened',0,'Fernwood Labs published this. [1]'))==='EVENT_DATE_MISSING');
ok('no-story-without-the-attack',$wrong(static function($d){$d->how_attack_works=[];$d->attributions=array_values(array_filter($d->attributions,static fn($a)=>!str_starts_with($a->field,'/how_attack_works/')));})==='MECHANISM_MISSING');
ok('fact-is-literal',$wrong(static function($d){$d->facts[0]->parts[0]->text.=' indeed';})==='FACT_NOT_IN_EVIDENCE');ok('link-to-the-original',$wrong(static function($d){$d->investigation->url='https://reports.fernwood-labs.org/2026/other/';})==='TARGET_MISMATCH');
ok('cve-article-is-another-type',$wrong(static function($d){$d->schema='cyberdat-content-document/6';})!=='PASS');ok('model-calls-are-counted',$wrong(static function($d,$r){$r->provenance->calls[0]->stage=$r->provenance->calls[0]->role='repair';})==='INVALID_PROVENANCE');
$done=$send('complete',$result());if($done['status']!==200){throw new RuntimeException(json_encode($done['body']));}ok('draft-waits-for-a-person',$done['body']->state==='draft_ready'&&$s->read($id)['status']==='draft_ready');

// ---- what the reader sees
$doc=json_decode($db->get_var("SELECT document FROM {$prefix}versions WHERE job_id=$id"),true);$html=cdca_article_render($doc,json_decode(CDCA_C2_JSON::canonical($input->evidence_snapshot),true),['id'=>'test']);
ok('whose-investigation-and-the-link',str_contains($html,'Investigation by Fernwood Labs, published on 15 October 2026')&&substr_count($html,'href="https://reports.fernwood-labs.org/2026/paper-lantern-ledgerdesk/"')===2&&str_contains($html,'Vendor investigation'));
ok('no-product-row-no-cve',!str_contains($html,'<dt>CVE</dt>')&&!str_contains($html,'<dt>Product</dt>')&&str_contains($html,'<dt>Events</dt>')&&str_contains($html,'How the attack works'));
$view=cdca_story_cover_document($doc,json_decode(CDCA_C2_JSON::canonical($input->evidence_snapshot),true));ok('cover-names-the-publisher',$view['key_facts']['product']==='Investigation by Fernwood Labs'&&$view['key_facts']['cve']===null);

// ---- the owner's page
ob_start();cdca_investigation_page();$page=ob_get_clean();ok('page-shows-switch-list-and-decisions',str_contains($page,'(now ON)')&&str_contains($page,'value="https://reports.fernwood-labs.org/feed/"')&&str_contains($page,'article · FROZEN · PAPER LANTERN')&&substr_count($page,'name="publishers[')===12);
$row=['name'=>'New Lab','feed'=>'https://blog.new-lab.org/rss/','article_prefix'=>'https://blog.new-lab.org/posts','voices'=>'New Lab Research, New Lab','products'=>'Shield, Shield'];$form=['_wpnonce'=>'cdca_investigation_publishers','revision'=>'1','publishers'=>[['id'=>'fernwood-labs','name'=>'Fernwood Labs','feed'=>$publisher['feed'],'article_prefix'=>$publisher['article_prefix'],'voices'=>'Fernwood Labs','products'=>'Fernwood Shield'],$row,['name'=>'']]];
ok('form-needs-its-own-nonce',refused(static fn()=>cdca_investigation_submit('publishers',['_wpnonce'=>'x']+$form))==='content_forbidden');cdca_investigation_submit('publishers',$form);$list=CDCA_C2_Investigation_Publishers::all();
ok('owner-adds-a-publisher',array_column($list,'id')===['fernwood-labs','new-lab']&&$list[1]['article_prefix']==='https://blog.new-lab.org/posts/'&&$list[1]['voices']===['New Lab Research','New Lab']&&$list[1]['products']===['Shield']&&$list[0]===$publisher);
cdca_investigation_submit('settings',['_wpnonce'=>'cdca_investigation_settings','revision'=>'1','daily_limit'=>'2']);ok('owner-switches-off',$import->control()===['enabled'=>0,'daily_limit'=>2,'revision'=>2]);

// ---- the owner takes a publisher off the list
ok('still-fresh',cdca_research_current($s->read($id)));$GLOBALS['options'][CDCA_C2_Investigation_Publishers::OPTION]=json_encode(['revision'=>3,'publishers'=>[array_replace($publisher,['id'=>'somebody-else'])]]);ok('taken-off-the-list',!cdca_research_current($s->read($id)));
foreach($tables as $t){$db->query('DROP TABLE IF EXISTS '.$prefix.$t);}
echo json_encode(['status'=>'PASS','checks'=>count($checks)]),"\n";
