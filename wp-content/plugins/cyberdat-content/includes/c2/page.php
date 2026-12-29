<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/**
 * Document 8, an article made for its page (owner 26.12). The same as v2.5/page_reference.py, written once more in PHP.
 * document() and provenance() refuse what does not belong to the job or could do harm. check() compares five things with the
 * source (numbers, versions, dates, names, copied text); what it finds is a mark for the editor and never a refusal.
 */
final class CDCA_C2_Page {
 public const DOCUMENT='cyberdat-content-document/8';
 public const POLICY='c2-page/1';
 private const PLACES=['headline','subheadline','in_short','what_it_is','what_happened','explanation','steps','attack','attacker_gets','impact','what_this_means','what_to_do','unknowns'];
 private const ACTIVE='~<\s*[A-Za-z!/?]|\]\(|\b(?:javascript|vbscript):\S|\bdata:text/|\bhttps?://~iu';
 private const STANDING=['dueDate'=>'~.~u','requiredAction'=>'~\bBOD ~u','knownRansomwareCampaignUse'=>'~^Unknown$~Du'];
 private const M='(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b\.?';
 private const VERSION='(?<![\w.])[vV]?(\d+(?:\.\d+)+(?:[-+_][A-Za-z0-9.]*[A-Za-z0-9]|[A-Z]\d+(?:\.\d+)*)?)';
 private const NUMBER='(?<![\w.,-])[$€£]?(\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?=%|[^\w.]|\.(?!\d)|$|[kKmMbB]\b)';
 private const WORD='[^\W_](?:[\w.\'’&+#/-]*[\w+#])?';
 private const QUOTE='[“"]([^“”"]+)[”"]|(?<!\w)[‘\']([^‘’\']+)[’\'](?!\w)';
 private const TOLD='\d+(?:\.\d+)+|\w+';
 private static ?array $rules=null;

 public static function rules(): array {
  if(self::$rules===null){$root=dirname(__DIR__,2).'/resources/c2/group/';$sha=null;foreach(json_decode(file_get_contents($root.'manifest.json'),true,64,JSON_THROW_ON_ERROR)['files'] as $e){if($e['path']==='page-checks.json'){$sha=$e['sha256'];}}
   $file=$root.'page-checks.json';CDCA_C2_Error::need(is_string($sha)&&is_file($file)&&!is_link($file)&&hash_equals($sha,hash_file('sha256',$file)),'CAPACITY_UNAVAILABLE');self::$rules=json_decode(file_get_contents($file),true,64,JSON_THROW_ON_ERROR);}
  return self::$rules;
 }
 public static function is(mixed $doc): bool {$schema=is_object($doc)?($doc->schema??''):(is_array($doc)?($doc['schema']??''):'');return $schema===self::DOCUMENT;}

 // ---- the job and its document
 public static function result(stdClass $r,stdClass $input,int $now): stdClass {
  self::provenance($r->provenance,$input->generation,$now);self::document($r->document,$input);
  return CDCA_C2_JSON::object(['policy'=>self::POLICY,'schema_valid'=>true,'input_hash_match'=>true,'facts_valid'=>true,'no_active_content'=>true,'credentials_absent'=>true,'violations'=>[]]);
 }
 /** Tags, links and scripts have no place in a text. */
 public static function active(string $text): bool {return preg_match(self::ACTIVE,$text)===1;}
 public static function document(stdClass $doc,stdClass $input): void {
  $view=json_decode(CDCA_C2_JSON::canonical($doc),true);$need=CDCA_C2_Error::need(...);
  $need($doc->schema===self::DOCUMENT&&($doc->covered_cves??null)===($input->brief->covered_cves??null),'TARGET_MISMATCH');
  $need($doc->source_ids===array_map(static fn($s)=>$s->id,$input->evidence_snapshot->sources),'CITATION_UNKNOWN');
  $need(in_array(count($doc->steps),[0,3,4],true)&&!($doc->steps&&($doc->attack!==''||$doc->attacker_gets!=='')),'INVALID_SCHEMA');
  // optional: the paragraphs in front of the cards, never without them
  $need($doc->steps||empty($doc->explanation),'INVALID_SCHEMA');
  foreach([...array_column(self::fields($view),1),$view['update'],...$view['conditions'],...array_merge(...array_map('array_values',$view['extra_rows'])),...array_column($view['marks'],'text'),...array_column($view['marks'],'why')] as $text){$need(!self::active($text),'ACTIVE_CONTENT');}
 }
 /** Who wrote and who checked: one line for each with the sums of all its answers, both by the first model of the job. */
 public static function provenance(stdClass $p,stdClass $g,int $now): void {
  $ok=static fn(bool $x)=>CDCA_C2_Error::need($x,'INVALID_PROVENANCE');$model=$g->allowed_models[0];$calls=$p->calls;
  $ok($p->model===$model->name&&hash_equals($model->digest,$p->model_digest)&&$p->fallback_reason===null&&in_array(array_column($calls,'stage'),[['draft'],['draft','verify']],true));
  $start=strtotime($p->started_at);$end=strtotime($p->completed_at);$ok($start!==false&&$end!==false&&$start<=$end&&abs($now-$end)<=300&&array_sum(array_column($calls,'duration_ms'))<=$p->duration_ms+1000);
  $known=!in_array(null,array_map(static fn($c)=>$c->tokens->input,$calls),true);$sum=static fn(string $k)=>$known?array_sum(array_map(static fn($c)=>$c->tokens->$k,$calls)):null;
  $ok($p->tokens->input===$sum('input')&&$p->tokens->output===$sum('output')&&$p->tokens->unavailable_reason===($known?null:'not_reported'));
 }

 // ---- the source as the journalist got it
 public static function source(array $snapshot): string {
  $out=[];$one=static fn(string $t)=>preg_replace('/\s+/u',' ',$t);
  foreach($snapshot['sources']??[] as $s){
   $name=is_array($s['publisher']??null)?$s['publisher']['name']:(string)($s['publisher']??'');$rows=[];$seen='';$heading=null;
   foreach($s['fragments']??[] as $f){
    $text=self::trim($f['text']);$flat=$one($text);$label=null;if(($s['role']??'')==='cisa_kev'&&preg_match('~(?:cisa_original\.|projection=|/)([A-Za-z]+)(?:#|;|$)~D',(string)($f['locator']??''),$m)){$label=$m[1];}
    if($text===''||str_contains($seen,$flat)||$label!==null&&isset(self::STANDING[$label])&&preg_match(self::STANDING[$label],$text)){continue;}
    $seen.=' '.$flat;if(!empty($f['heading'])&&$f['heading']!==$heading){$heading=$f['heading'];$rows[]='## '.$heading;}
    $rows[]=($label!==null?strtolower(preg_replace('/(?<=[a-z])(?=[A-Z])/',' ',$label)).': ':'').$text;
   }
   $day=substr((string)($s['published_at']??''),0,10);$out[]='=== '.$name.': '.$s['title'].($day!==''?', published '.$day:'')." ===\n".implode("\n",$rows);
  }
  return implode("\n\n",$out);
 }
 private static function trim(string $t): string {return preg_replace('/^\s+|\s+$/uD','',$t);}

 // ---- the five checks
 /** [[place, text]] of every text the journalist wrote, in the order of the page. */
 public static function fields(array $doc): array {
  $out=[];foreach(self::PLACES as $k){$v=$doc[$k]??null;if(is_array($v)){foreach($v as $i=>$x){if(is_array($x)){foreach(['title','text'] as $p){$out[]=[$k.'/'.$i.'/'.$p,$x[$p]];}}else{$out[]=[$k.'/'.$i,$x];}}}elseif(is_string($v)&&$v!==''){$out[]=[$k,$v];}}return $out;
 }
 public static function sentences(string $text): array {
  $out=[];$start=0;$short=self::rules()['abbreviations'];preg_match_all('/[.!?][”"\'’)]*(?=\s+[“"\'‘(]?[A-Z0-9])/u',$text,$m,PREG_OFFSET_CAPTURE);
  foreach($m[0] as [$end,$at]){$before=substr($text,$start,$at+1-$start);if(array_filter($short,static fn($a)=>str_ends_with($before,$a))||preg_match('/\b[A-Z]\.$/uD',$before)){continue;}$stop=$at+strlen($end);$out[]=self::trim(substr($text,$start,$stop-$start));$start=$stop;}
  $out[]=self::trim(substr($text,$start));return array_values(array_filter($out,static fn($x)=>$x!==''));
 }
 /** [[[year or null, month, day or null], as it stands]] and the text without them. */
 private static function dates(string $text): array {
  $out=[];$M=self::M;
  $patterns=['ymd'=>'(\d{4})-(\d{2})-(\d{2})(?!\d)','dMy'=>'(\d{1,2})(?:st|nd|rd|th)?(?: of)? '.$M.'(?:,? (\d{4})\b)?','Mdy'=>$M.' (\d{1,2})(?:st|nd|rd|th)?\b(?!:)(?:,? (\d{4})\b)?','My'=>$M.',? (?:of )?(\d{4})\b','M'=>'(?:in|since|until|by|early|late|mid|during|of|from|before|after)[ -]'.$M];
  foreach($patterns as $order=>$p){$text=preg_replace_callback('~\b'.$p.'~iu',static function($m)use(&$out,$order): string {
   $int=static fn($i)=>isset($m[$i])&&$m[$i]!==''?(int)$m[$i]:null;[$y,$mo,$d]=match($order){'ymd'=>[$int(1),$int(2),$int(3)],'dMy'=>[$int(3),$m[2],$int(1)],'Mdy'=>[$int(3),$m[1],$int(2)],'My'=>[$int(2),$m[1],null],'M'=>[null,$m[1],null]};
   if(is_string($mo)){$mo=1+(int)array_search(substr(strtolower($mo),0,3),['jan','feb','mar','apr','may','jun','jul','aug','sep','oct','nov','dec'],true);}
   if($mo<1||$mo>12||$d!==null&&($d<1||$d>31)||$order==='M'&&!preg_match('/^[A-Z]/',$m[1])){return $m[0];}
   $out[]=[[$y,$mo,$d],self::trim($m[0])];return ' ';},$text);}
  return [$out,$text];
 }
 /** [[value or [low, high], as it stands]] of digits and of number words. */
 private static function numbers(string $text): array {
  $out=[];preg_match_all('~'.self::NUMBER.'~u',$text,$m,PREG_SET_ORDER);foreach($m as $x){$out[]=[self::whole(str_replace(',','',$x[1])),$x[0]];}
  $r=self::rules();$n=$r['number_words'];$s=$r['scales'];$vague=$r['vague_numbers'];$or=static fn(array $a)=>implode('|',array_keys($a));
  preg_match_all('/\b('.$or($n).')(?:[- ]('.$or(array_filter($n,static fn($v)=>$v<10)).'))?(?: ('.$or($s).'))?\b(?!-)|\b(?:a|one) ('.$or($s).')\b|\b('.$or($vague).')\b/iu',$text,$m,PREG_SET_ORDER|PREG_UNMATCHED_AS_NULL);
  foreach($m as $x){$g=array_map(static fn($v)=>$v===null?null:strtolower($v),array_slice($x,1))+[null,null,null,null,null];
   $out[]=[$g[4]!==null?$vague[$g[4]]:($g[3]!==null?$s[$g[3]]:($n[$g[0]]+($g[1]!==null&&$n[$g[0]]>=20?$n[$g[1]]:0))*($g[2]!==null?$s[$g[2]]:1)),$x[0]];}
  return $out;
 }
 private static function whole(string $digits): int|string {$d=ltrim($digits,'0');return strlen($d)<18?(int)$d:$d;}
 private static function flat(string $t): string {return self::trim(preg_replace('/\s+/u',' ',preg_replace('/[‘’ʼ]/u',"'",preg_replace('/[“”]/u','"',$t))));}
 /** The source, read once: its dates, versions, numbers, words and running text. */
 public static function read(string $source): array {
  $text=preg_replace('/\s+/u',' ',$source);[$dates,$rest]=self::dates($text);$V='~'.self::VERSION.'~u';preg_match_all($V,$text,$v);$numbers=[];foreach(self::numbers(preg_replace($V,' ',preg_replace('/\bCVE-\d+-\d+/u',' ',$rest))) as [$n]){if(!is_array($n)&&!($n>=1900&&$n<2100)){$numbers[$n]=true;}}$counts=$numbers;
  preg_match_all('/\d+/u',$text,$d);foreach($d[0] as $x){if(strlen($x)<13){$numbers[self::whole($x)]=true;}}
  // "two flaws": the source names two
  preg_match_all('/\bCVE-\d{4}-\d{4,}\b/u',mb_strtoupper($text),$ids);if($ids[0]){$numbers[count(array_unique($ids[0]))]=true;}
  $words=[];$starts=[];preg_match_all('~'.self::WORD.'~u',$text,$w);foreach($w[0] as $x){$x=mb_strtolower($x);$words[$x]=true;foreach(preg_split("~[-/.&'’+#]~u",$x) as $p){$words[$p]=true;}}
  foreach(array_keys($words) as $x){$x=(string)$x;if(str_ends_with($x,'os')&&mb_strlen($x)>4){$starts[mb_substr($x,0,-1)]=$starts[mb_substr($x,0,-2)]=true;}}
  preg_match_all('/'.self::TOLD.'/u',mb_strtolower($text),$t);
  // The branch of a release, 8.2 of 8.2.14, is a name everybody uses for it.
  $branches=[];foreach($v[1] as $x){preg_match('/^\d+(?:\.\d+)+/',$x,$b);$part=explode('.',$b[0]);for($i=2;$i<=count($part);$i++){$branches[]=implode('.',array_slice($part,0,$i));}}
  // "a September attack": the month is known
  preg_match_all('~\b'.self::M.'~iu',$text,$named);foreach($named[1] as $x){if(preg_match('/^[A-Z]/',$x)){$dates[]=[[null,1+(int)array_search(substr(strtolower($x),0,3),['jan','feb','mar','apr','may','jun','jul','aug','sep','oct','nov','dec'],true),null],$x];}}
  return ['dates'=>array_column($dates,0),'versions'=>array_flip(array_merge(array_map('strtolower',$v[1]),$branches)),'numbers'=>$numbers,'counts'=>$counts,'vague'=>array_filter(array_keys(self::rules()['vague_numbers']),static fn($x)=>preg_match('/\b'.$x.'\b/iu',$text)===1),'words'=>$words,'starts'=>$starts,'plain'=>array_flip(self::rules()['plain_names']),'run'=>' '.implode(' ',$t[0]).' ','flat'=>mb_strtolower(self::flat($text))];
 }
 /** The word, its singular, or the beginning of a name of the source: "Mac" of "macOS". */
 private static function knows(array $src,string $w): bool {
  $one=str_ends_with($w,'s')?mb_substr($w,0,-1):$w;foreach([$w,$one] as $x){if(isset($src['words'][$x])||isset($src['plain'][$x])){return true;}}return mb_strlen($one)>2&&isset($src['starts'][$one]);
 }
 /** $general: a paragraph that explains a technology may name protocols, formats and languages the source does not have. */
 private static function hasName(array $src,string $w,bool $general): bool {
  $tech=$general?self::rules()['technology']:[];$known=static fn(string $x)=>self::knows($src,$x)||in_array($x,$tech,true)||str_ends_with($x,'s')&&in_array(substr($x,0,-1),$tech,true);
  if($known(mb_strtolower($w))){return true;}
  foreach(preg_split("~[-/.&'’+#]~u",$w) as $p){if($p!==''&&!$known(mb_strtolower($p))&&!(preg_match('/\p{Ll}/u',$p)&&!preg_match('/\p{Lu}/u',$p))&&!(preg_match('/^\d+$/D',$p)&&isset($src['numbers'][self::whole($p)]))){return false;}}return true;
 }
 private static function names(string $sentence,bool $titled): array {
  // "TLS (Transport Layer Security)": the words of an abbreviation are no other name
  preg_match_all('/\b[A-Z]{3,6}\b/u',$sentence,$m);foreach(array_unique($m[0]) as $a){$sentence=preg_replace_callback('/\b'.implode('[ -](?:(?:and|of|for|the|to|in) )?',array_map(static fn($c)=>$c.'[a-z]+',str_split($a))).'\b/u',static fn($x)=>strtolower($x[0]),$sentence);}
  $out=[];preg_match_all('~'.self::WORD.'~u',$sentence,$m,PREG_OFFSET_CAPTURE);
  foreach($m[0] as $i=>[$w,$at]){$w=preg_replace("/['’]s$/uD",'',$w);$opens=$i===0||preg_match('/[:“"(—–]\s*$/uD',substr($sentence,0,$at));
   if(preg_match('/[^\W\d_]/u',$w)&&(preg_match('/.[A-Z]|\d/u',$w)&&!preg_match('/^\d+(?:st|nd|rd|th|s|[kKmMbB])$/uD',$w)||self::big($w)&&!$opens&&!$titled)){$out[]=$w;}}
  return array_values(array_unique($out));
 }
 private static function big(string $w): bool {return preg_match('/^\p{Lu}/u',$w)===1;}
 /** [['place', 'sentence', 'kind', 'what']]; kind: number, version, date, name, copied, quote. $fields: [[place, text]] of another kind of document. */
 public static function check(array $doc,string|array $source,?array $fields=null): array {
  $src=is_array($source)?$source:self::read($source);$out=[];$r=self::rules();$V='~'.self::VERSION.'~u';$Q='~'.self::QUOTE.'~u';
  foreach($fields??self::fields($doc) as [$place,$text]){
   preg_match_all('/[^\W\d_]{3,}/u',$text,$b);$titled=(bool)preg_match('/(?:headline|title|impact)$/D',$place)&&count($b[0])>1&&!array_filter($b[0],static fn($w)=>!self::big($w)&&!in_array($w,$r['title_small'],true));
   foreach(self::sentences($text) as $s){$say=static function(string $kind,string $what)use(&$out,$place,$s): void {$out[]=['place'=>$place,'sentence'=>$s,'kind'=>$kind,'what'=>$what];};
    [$found,$rest]=self::dates($s);foreach($found as [$d,$x]){if(!array_filter($src['dates'],static fn($k)=>$d[1]===$k[1]&&($d[2]===null||$d[2]===$k[2])&&($d[0]===null||$k[0]===null||$d[0]===$k[0]))){$say('date',$x);}}
    preg_match_all($V,$rest,$m,PREG_SET_ORDER);foreach($m as $x){if(!isset($src['versions'][strtolower($x[1])])){$say('version',$x[0]);}}
    foreach(self::numbers(preg_replace($V,' ',$rest)) as [$v,$x]){$has=is_array($v)?in_array(strtolower($x),$src['vague'],true)||(bool)array_filter(array_keys($src['counts']),static fn($n)=>$n>=$v[0]&&$n<=$v[1]):isset($src['numbers'][$v]);if(!$has){$say('number',$x);}}
    foreach(self::names(preg_replace_callback($V,static fn($x)=>str_repeat(' ',mb_strlen($x[0])),$s),$titled) as $w){if(!self::hasName($src,$w,str_starts_with($place,'explanation')||$place==='term_text'||str_starts_with($place,'what_is_new')||str_starts_with($place,'how_it_works'))){$say('name',$w);}}
    preg_match_all($Q,$s,$m,PREG_SET_ORDER);foreach($m as $x){$q=$x[1]!==''?$x[1]:$x[2];if(count(preg_split('/\s+/u',self::trim($q)))>=$r['quote_words']&&!str_contains($src['flat'],mb_strtolower(preg_replace('/[.,;:!? ]+$/uD','',self::flat($q))))){$say('quote',$q);}}
    preg_match_all('/'.self::TOLD.'/u',mb_strtolower(preg_replace($Q,' | ',$s)),$m);$bare=$m[0];$n=$r['copied_words'];for($i=0;$i<=count($bare)-$n;$i++){$run=implode(' ',array_slice($bare,$i,$n));if(str_contains($src['run'],' '.$run.' ')){$say('copied',$run);break;}}
   }
  }
  return $out;
 }
}
