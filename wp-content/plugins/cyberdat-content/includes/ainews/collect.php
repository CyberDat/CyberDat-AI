<?php
/**
 * Collecting: sources that are due, their new entries, the text of each entry, and the refusals the code can decide alone. A source that
 * fails is written down and asked again later; the others go on. Runs from WP-CLI only and touches no table of Cybersecurity.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_AI_Collect {
 private $http;private $clean;
 /** @param callable|null $http source => object with fetch(url); @param callable|null $clean text => void, throws CDCA_C2_Error on a finding */
 public function __construct(public readonly CDCA_AI_Store $a,?callable $http=null,?callable $clean=null) {$this->http=$http??static fn(array $s)=>new CDCA_AI_HTTP($s);$this->clean=$clean??[CDCA_C2_Vendor::class,'pid'];}

 public function run(bool $all=false): array {
  $a=$this->a;$db=$a->s->db;$guard='cdca_ai_'.substr(hash('sha256',$a->s->p),0,32);cdca_need((int)$db->get_var($db->prepare('SELECT GET_LOCK(%s,0)',$guard))===1,'ai_busy');$out=[];
  try{
   $this->expire();$n=0;
   foreach(CDCA_AI_Sources::all() as $id=>$s){
    $state=$a->row("SELECT * FROM {$a->t('sources')} WHERE source=%s",$id);$due=$all||!$state||(int)$state['next_at']<=$a->now();$waiting=$a->row("SELECT id FROM {$a->t('items')} WHERE source=%s AND state='new' LIMIT 1",$id)!==null;
    if(!$due&&!$waiting||$n>=(int)CDCA_AI_Sources::policy('sources_per_run')&&!$all){continue;}++$n;
    try{$out[$id]=$this->source($s,$due);}catch(Throwable $e){$out[$id]=['error'=>self::code($e)];$this->failed($s,self::code($e));}
   }
   return $out;
  }finally{$db->get_var($db->prepare('SELECT RELEASE_LOCK(%s)',$guard));}
 }
 public static function code(Throwable $e): string {return preg_match('/^[A-Za-z][A-Za-z0-9_]{2,63}$/D',$e->getMessage())?$e->getMessage():'AI_SOURCE_ERROR';}
 private function failed(array $s,string $code,int $after=0): void {
  $a=$this->a;$old=$a->row("SELECT * FROM {$a->t('sources')} WHERE source=%s",$s['id']);$this->state($s['id'],['next_at'=>$a->now()+max(3600,min(86400,$after)),'last_try'=>$a->now(),'error'=>substr($code,0,64)]);
  if(($old['error']??'')!==$code){$a->log('SOURCE_FAILED',$code,$s['id']);}
 }
 private function state(string $id,array $d): void {$a=$this->a;if($a->row("SELECT source FROM {$a->t('sources')} WHERE source=%s",$id)===null){$a->insert('sources',['source'=>$id]+$d);}else{$a->update('sources',$d,['source'=>$id]);}}

 private function source(array $s,bool $due): array {
  $a=$this->a;$client=($this->http)($s);$found=0;$read=0;$oldest=$a->now()-86400*(int)CDCA_AI_Sources::policy('fresh_days');
  if($due){
   $r=$client->fetch($s['url']);if(isset($r['error'])){$this->failed($s,(string)$r['error'],(int)($r['retry_after']??0));return ['error'=>$r['error']];}
   $entries=CDCA_AI_Read::entries($s,$r['body']);cdca_need((bool)$entries||$s['only']!=='','AI_LIST_EMPTY');$old=false;
   foreach($entries as $e){
    if($e['published']){if($e['published']<$oldest||$e['published']>$a->now()+86400){$old=true;continue;}}elseif($old){continue;}    // a list goes from new to old
    if($this->add($s,$e)){++$found;}
   }
   $this->state($s['id'],['next_at'=>$a->now()+$s['seconds']-300,'last_try'=>$a->now(),'last_ok'=>$a->now(),'error'=>'','found'=>count($entries)]);
  }
  foreach($a->rows("SELECT * FROM {$a->t('items')} WHERE source=%s AND state='new' ORDER BY published DESC,id LIMIT %d",$s['id'],(int)CDCA_AI_Sources::policy('pages_per_source')) as $i){
   if($i['body']===''){
    $r=$client->fetch(CDCA_AI_Read::address($s,$i['url']));
    if(isset($r['error'])){if(in_array($r['error'],['ENRICHMENT_BUDGET_EXCEEDED','ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET'],true)){break;}$t=(int)$i['tries']+1;if($t>=3||str_starts_with((string)$r['error'],'ROBOTS_DENIED')){$a->drop($i,'PAGE_UNREADABLE',(string)$r['error']);}else{$a->update('items',['tries'=>$t,'updated'=>$a->now()],['id'=>$i['id']]);}continue;}
    try{$i=$this->fill($s,$i,$r['body'],$client);}catch(CDCA_Error $e){$a->drop($i,'PAGE_UNREADABLE',$e->getMessage());continue;}
   }
   ++$read;$this->judge($s,$i,$oldest);
  }
  return ['new'=>$found,'read'=>$read];
 }
 private function add(array $s,array $e): bool {
  $a=$this->a;$hash=hash('sha256',$e['url']);if($a->row("SELECT id FROM {$a->t('items')} WHERE url_hash=%s",$hash)!==null){return false;}
  $a->insert('items',['source'=>$s['id'],'url_hash'=>$hash,'url'=>$e['url'],'title'=>mb_substr($e['title'],0,380),'published'=>$e['published'],'lead'=>mb_substr($e['lead'],0,1000),'body'=>$e['text'],'state'=>'new','created'=>$a->now(),'updated'=>$a->now()]);return true;
 }
 private function fill(array $s,array $i,string $body,object $client): array {
  if($s['kind']==='hf_models'){$p=['title'=>$i['title'],'published'=>(int)$i['published'],'text'=>CDCA_AI_Read::markdown($body),'links'=>[]];}else{$p=CDCA_AI_Read::page($body,$s['kind']==='list'?'':$i['title']);}
  // The feed knows its titles; a list has only the words of a link.
  if($s['kind']==='list'&&$p['title']!==''){$i['title']=mb_substr($p['title'],0,380);}if(!(int)$i['published']){$i['published']=$p['published'];}$i['body']=$p['text'];
  if($s['follow']!==''){$n=0;foreach($p['links'] as $l){if($n<2&&str_starts_with($l,$s['follow'])&&CDCA_AI_Sources::allows($l,$s)){++$n;$r=$client->fetch($l);if(!isset($r['error'])){try{$i['body'].="\n## Model catalog: ".basename($l)."\n".CDCA_AI_Read::page($r['body'],'',(int)CDCA_AI_Sources::policy('follow_most'))['text'];}catch(CDCA_Error $e){/* The article itself is complete. */}}}}}
  if(trim($i['lead'])===''){$i['lead']=mb_substr(CDCA_AI_Read::flat(preg_replace('/^(?:#+|-|\|) ?/m','',$i['body'])),0,1000);}
  $this->a->update('items',['title'=>$i['title'],'published'=>$i['published'],'lead'=>$i['lead'],'body'=>$i['body'],'updated'=>$this->a->now()],['id'=>$i['id']]);return $i;
 }
 /** What needs no editor: too old, not about AI, a vulnerability, a page without text, a text that tries to give orders to a model. */
 public static function refusal(array $s,array $i,int $oldest): ?string {
  $all=$i['title']."\n".$i['lead']."\n".$i['body'];$words=preg_match_all('~'.CDCA_AI_Sources::policy('ai_words').'~u',$i['title']."\n".mb_substr($i['body'],0,6000));
  if(!(int)$i['published']){return 'NO_DATE';}if((int)$i['published']<$oldest){return 'TOO_OLD';}
  if($s['ai_only']&&$words<2&&!preg_match('~'.CDCA_AI_Sources::policy('ai_words').'~u',$i['title'])){return 'NOT_ABOUT_AI';}
  if(preg_match('/\bCVE-\d{4}-\d{4,}/i',$i['title'])||preg_match('/\bCVE-\d{4}-\d{4,}/i',$all)&&preg_match('/vulnerab|exploit|patch(?:es)?\b|zero-day|security (?:advisory|update)/i',$i['title'])){return 'VULNERABILITY';}
  if($s['role']==='main'&&mb_strlen($i['body'])<(int)CDCA_AI_Sources::policy('text_least')){return 'TOO_SHORT';}
  return null;
 }
 private function judge(array $s,array $i,int $oldest): void {
  $a=$this->a;$no=self::refusal($s,$i,$oldest);if($no!==null){$a->drop($i,$no);return;}
  try{($this->clean)($i['title']."\n".$i['body']);}
  catch(CDCA_C2_PID_Infrastructure $e){$a->log('CHECK_UNAVAILABLE',$e->reason,$s['id'],(int)$i['id']);return;}      // stays new and is checked again
  catch(CDCA_C2_Error $e){$a->drop($i,'PROMPT_INJECTION');return;}
  $a->update('items',['state'=>'ready','updated'=>$a->now()],['id'=>$i['id']]);
 }
 /** News past its week leaves the choice; old rows and an old journal are taken away. */
 private function expire(): void {
  $a=$this->a;foreach($a->rows("SELECT id,title,source FROM {$a->t('items')} WHERE state IN ('new','ready','taken') AND published>0 AND published<%d LIMIT 200",$a->now()-86400*(int)CDCA_AI_Sources::policy('fresh_days')) as $i){$a->drop($i,'TOO_OLD');}
  $keep=$a->now()-86400*(int)CDCA_AI_Sources::policy('keep_days');$a->s->query($a->s->db->prepare("DELETE FROM {$a->t('items')} WHERE state='dropped' AND updated<%d",$keep));$a->s->query($a->s->db->prepare("DELETE FROM {$a->t('log')} WHERE created<%d",$keep));
 }

 // ---- the check of all sources, once, from the server itself
 /** Reads the list of every source and one of its articles under the real name of the client and stores nothing. */
 public static function check(?callable $http=null,?callable $say=null): array {
  $out=[];foreach(CDCA_AI_Sources::all() as $id=>$s){
   $row=['source'=>$id,'list'=>'','entries'=>0,'newest'=>'','page'=>'','chars'=>0];
   try{
    $client=$http?$http($s):new CDCA_AI_HTTP($s);$r=$client->fetch($s['url']);$row['list']=isset($r['error'])?(string)$r['error']:'OK';
    if($row['list']==='OK'){$e=CDCA_AI_Read::entries($s,$r['body']);$row['entries']=count($e);$t=array_filter(array_column($e,'published'));$row['newest']=$t?gmdate('Y-m-d',max($t)):'';
     $first=array_values(array_filter($e,static fn($x)=>$x['text']===''))[0]??null;if(!$e&&$s['only']===''){$row['page']='AI_LIST_EMPTY';}elseif($first===null){$row['page']='IN_LIST';$row['chars']=mb_strlen($e[0]['text']??'');}
     else{$p=$client->fetch(CDCA_AI_Read::address($s,$first['url']));$row['page']=isset($p['error'])?(string)$p['error']:'OK';if($row['page']==='OK'){$row['chars']=mb_strlen($s['kind']==='hf_models'?CDCA_AI_Read::markdown($p['body']):CDCA_AI_Read::page($p['body'])['text']);if($row['chars']<200){$row['page']='NO_TEXT';}}}}
   }catch(Throwable $e){$code=self::code($e);if($row['list']===''){$row['list']=$code;}else{$row['page']=$code;}}
   $row['ok']=$row['list']==='OK'&&in_array($row['page'],['OK','IN_LIST'],true);$out[]=$row;if($say){$say($row);}
  }return $out;
 }
}
