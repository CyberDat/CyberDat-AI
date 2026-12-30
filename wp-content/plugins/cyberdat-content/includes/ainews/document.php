<?php
/**
 * One article of AI News as the PC writes it and the owner corrects it: plain texts in the blocks of the finished page. What could do
 * harm or has no place on the page is refused; numbers, versions, dates, names and quotes are compared with the source, and what
 * differs is a mark for the editor, never a refusal. The checks themselves are those of document 8 (CDCA_C2_Page).
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_AI_Document {
 public const DOCUMENT='cyberdat-ai-news-document/1';
 /** place => [most characters, least entries, most entries]; entries null: one text. */
 private const TEXTS=['headline'=>[130,null,null],'dek'=>[300,null,null],'short_version'=>[220,3,3],'what_is_new'=>[1100,1,4],'why_it_matters'=>[1100,1,3],'unknowns'=>[500,1,3]];
 private const MORE=[1100,0,3];
 public const LISTS=['short_version','what_is_new','why_it_matters','unknowns','the_numbers','how_to_try','changes_on_bill','how_it_works','dates_that_matter','who_must_act','specs','who_it_is_for','key_facts'];
 private const SIDE=['term_name'=>60,'term_text'=>320,'cover_company'=>40,'cover_product'=>60,'cover_line'=>60,'commands'=>500,'chart_caption'=>120,'chart_by'=>80];

 public static function is(mixed $doc): bool {$s=is_object($doc)?($doc->schema??''):(is_array($doc)?($doc['schema']??''):'');return $s===self::DOCUMENT;}
 /** The sections of this type besides the common ones, in reading order: key => heading. */
 public static function sections(string $type): array {return array_diff_key(cdan_sections($type),['what_is_new'=>1,'why_it_matters'=>1,'unknowns'=>1]);}
 private static function text(mixed $v,int $most,string $at,bool $empty=false): void {
  $ok=is_string($v)&&mb_check_encoding($v,'UTF-8')&&mb_strlen($v)<=$most&&!preg_match($at==='/commands'?'/[^\P{Cc}\n]/u':'/\p{Cc}/u',$v)&&($empty||trim($v)!=='');if(!$ok){throw new CDCA_C2_Error('INVALID_SCHEMA',$at);}
  if($at!=='/commands'&&CDCA_C2_Page::active($v)){throw new CDCA_C2_Error('ACTIVE_CONTENT',$at);}
 }
 public static function document(stdClass $doc,stdClass $input): void {
  $d=json_decode(CDCA_C2_JSON::canonical($doc),true);$type=$d['type']??'';$need=static function(bool $x,string $at,string $code='INVALID_SCHEMA'){if(!$x){throw new CDCA_C2_Error($code,$at);}};
  $need(self::is($d)&&($d['language']??'')==='en','/schema');$need(is_string($type)&&isset(cdan_types()[$type]),'/type');$need(isset(cdan_topics()[$d['topic']??'']),'/topic');$more=self::sections($type);
  $need(!array_diff(array_keys($d),['schema','language','type','topic','key_facts','chart_rows','source_ids','marks'],array_keys(self::TEXTS),array_keys($more),array_keys(self::SIDE)),'/');
  foreach(self::TEXTS+array_fill_keys(array_keys($more),self::MORE) as $k=>[$most,$low,$high]){
   if($low===null){self::text($d[$k]??null,$most,'/'.$k);continue;}$v=$d[$k]??[];$need(is_array($v)&&array_is_list($v)&&count($v)>=$low&&count($v)<=$high,'/'.$k);foreach($v as $i=>$t){self::text($t,$most,'/'.$k.'/'.$i);}
  }
  foreach(self::SIDE as $k=>$most){self::text($d[$k]??null,$most,'/'.$k,!in_array($k,['cover_product','cover_line'],true));}$need(($d['term_name']==='')===($d['term_text']===''),'/term_name');
  $facts=$d['key_facts']??null;$names=cdan_types()[$type]['facts'];$need(is_array($facts)&&array_is_list($facts)&&count($facts)>=1&&count($facts)<=count($names),'/key_facts');
  foreach($facts as $i=>$f){$need(is_array($f)&&array_keys($f)===['name','value']&&in_array($f['name'],$names,true),'/key_facts/'.$i);self::text($f['value'],90,'/key_facts/'.$i.'/value');}$need(count(array_unique(array_column($facts,'name')))===count($facts),'/key_facts');
  $rows=$d['chart_rows']??null;$need(is_array($rows)&&array_is_list($rows)&&count($rows)!==1&&count($rows)<=8&&(!$rows||$d['chart_by']!==''),'/chart_rows');foreach($rows as $i=>$r){$need(is_array($r)&&array_keys($r)===['label','value']&&self::amount((string)$r['value'])!==null,'/chart_rows/'.$i);self::text($r['label'],60,'/chart_rows/'.$i.'/label');self::text($r['value'],30,'/chart_rows/'.$i.'/value');}
  $need(($d['source_ids']??null)===array_map(static fn($s)=>$s->id,$input->evidence_snapshot->sources),'/source_ids','CITATION_UNKNOWN');
  $need(is_array($d['marks']??null)&&array_is_list($d['marks'])&&count($d['marks'])<=60,'/marks');
  foreach($d['marks'] as $i=>$m){$need(is_array($m)&&array_keys($m)===['code','place','text','why']&&is_string($m['code'])&&preg_match('/^[A-Z][A-Z_]{1,31}$/D',$m['code'])===1,'/marks/'.$i);foreach(['place'=>80,'text'=>1200,'why'=>400] as $k=>$most){self::text($m[$k],$most,'/marks/'.$i.'/'.$k,true);}}
 }
 /** [[place, text]] of every text, in the order of the page; key_facts/0/value is the value of the first fact. */
 public static function fields(array $doc): array {
  $out=[];$add=static function(string $k)use(&$out,$doc): void {$v=$doc[$k]??null;if(is_array($v)){foreach($v as $i=>$t){$out[]=[$k.'/'.$i,$t];}}elseif(is_string($v)&&$v!==''){$out[]=[$k,$v];}};
  foreach(['headline','dek','short_version'] as $k){$add($k);}foreach($doc['key_facts']??[] as $i=>$f){$out[]=['key_facts/'.$i.'/value',$f['value']];}$add('term_name');$add('term_text');
  foreach(array_merge(['what_is_new','why_it_matters'],array_keys(self::sections($doc['type'])),['unknowns','cover_line']) as $k){$add($k);}return $out;
 }
 /** Places the owner may change but not empty. */
 public static function keep(string $place): bool {return in_array(explode('/',$place)[0],['headline','dek','short_version','cover_line'],true);}
 public static function limit(string $place): int {$k=explode('/',$place)[0];return $k==='key_facts'?90:(self::TEXTS[$k][0]??self::SIDE[$k]??self::MORE[0]);}
 public static function name(string $place): string {
  $p=explode('/',$place);$n=(int)($p[1]??0)+1;$more=['the_numbers'=>'The numbers','how_to_try'=>'How to try it','changes_on_bill'=>'What changes on your bill','how_it_works'=>'How it works','dates_that_matter'=>'Dates that matter','who_must_act'=>'Who must act','specs'=>'Specs','who_it_is_for'=>'Who it is for'];
  return match($p[0]){'headline'=>'Заголовок','dek'=>'Подзаголовок','short_version'=>'In 30 seconds, пункт '.$n,'what_is_new'=>'What is new, абзац '.$n,'why_it_matters'=>'Why it matters, абзац '.$n,'unknowns'=>'What we don’t know yet, пункт '.$n,'key_facts'=>'Таблица сбоку, строка '.$n,'term_name'=>'Термин сбоку','term_text'=>'Объяснение термина','cover_line'=>'Строка на обложке','commands'=>'Команды','chart_rows'=>'График',default=>isset($more[$p[0]])?$more[$p[0]].', абзац '.$n:'Вся статья'};
 }
 /** The number a bar of the chart is drawn with; null: no single number. */
 public static function amount(string $value): ?float {return preg_match('/^[^\d]{0,3}(\d{1,3}(?:,\d{3})+|\d+)(\.\d+)?\s*[^\d]{0,16}$/uD',trim($value),$m)===1?(float)(str_replace(',','',$m[1]).($m[2]??'')):null;}

 // ---- the source, and what in the article differs from it
 public static function source(array $snapshot): string {$out=[];foreach($snapshot['sources']??[] as $s){$out[]='=== '.$s['publisher'].': '.$s['title'].($s['published_at']!==''?', published '.$s['published_at']:'')." ===\n".$s['text'];}return implode("\n\n",$out);}
 public static function check(array $doc,array $snapshot): array {
  // A general word about a technology may come from the knowledge of the writer, so may the explained term.
  $places=array_values(array_filter(self::fields($doc),static fn($f)=>$f[0]!=='term_name'));
  return CDCA_C2_Page::check($doc,self::source($snapshot),$places);
 }
 /** The marks as the queue shows them: [['code','place','text','why','visible','wrong','todo']]. */
 public static function marks(array $doc,array $snapshot): array {
  $say=cdca_page_mark_words();$five=['NUMBER','VERSION','DATE','NAME','COPIED','QUOTE'];$out=[];$seen=[];$places=array_column(self::fields($doc),1,0);$all=[];
  foreach(self::check($doc,$snapshot) as $f){$all[]=['code'=>strtoupper($f['kind']),'place'=>$f['place'],'text'=>$f['sentence'],'why'=>$f['what']];}
  foreach($doc['marks']??[] as $m){if(!in_array($m['code'],$five,true)){$all[]=$m;}}
  foreach($all as $m){$key=$m['place'].'|'.$m['text'];$w=$say[$m['code']]??null;if($w!==null&&($m['text']!==''&&!str_contains($places[$m['place']]??'',$m['text'])||isset($seen[$key]))){$w=null;}if($w!==null){$seen[$key]=true;}$out[]=$m+['visible'=>$w!==null,'wrong'=>$w[0]??'','todo'=>$w[1]??''];}
  return $out;
 }

 // ---- the finished page
 /** The same article in the fields of the plugin AI News. */
 public static function post(array $doc,array $snapshot): array {
  $out=['type'=>$doc['type'],'format'=>'article','short_version'=>$doc['short_version'],'sections'=>[],'key_facts'=>array_column($doc['key_facts'],'value','name'),'commands'=>$doc['commands'],'sources'=>[]];
  foreach(array_keys(cdan_sections($doc['type'])) as $k){if(!empty($doc[$k])){$out['sections'][$k]=$doc[$k];}}
  if($doc['chart_rows']){$out['numbers']=['caption'=>$doc['chart_caption'],'by'=>$doc['chart_by'],'unit'=>str_contains($doc['chart_rows'][0]['value'],'%')?'percent':'','rows'=>array_map(static fn($r)=>$r+['amount'=>self::amount($r['value'])],$doc['chart_rows'])];}
  if($doc['term_name']!==''){$out['term']=['name'=>$doc['term_name'],'text'=>$doc['term_text']];}
  foreach($snapshot['sources']??[] as $s){$out['sources'][]=['publisher'=>$s['publisher'],'title'=>$s['title'],'url'=>$s['url'],'published'=>$s['published_at'],'role'=>$s['role']];}
  return cdan_clean($out);
 }
 /** What the cover reads: company with product, the short line, no chips; the logo is that of the product, else of the company. */
 public static function cover(array $doc): array {
  $company=$doc['cover_company'];$product=$doc['cover_product'];$has=$company===''||preg_match('/(?<![\p{L}\p{N}])'.preg_quote($company,'/').'(?![\p{L}\p{N}])/iu',$product);
  return ['product'=>$has?$product:$company.' '.$product,'primary_cve'=>null,'vendor'=>'','chips'=>[],'logo'=>['product'=>$product,'company'=>$company]];
 }
}
