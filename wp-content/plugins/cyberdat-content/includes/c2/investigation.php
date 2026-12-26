<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/investigation-source.php';
/**
 * c2-investigation/2 (owner 25.12): a publisher's own investigation, one source, no CVE, no KEV, no table of versions.
 * The same checks as v2.5/investigation_reference.py: literal facts of one attack, and every sentence compared with
 * exactly the facts it names: dates in the same sense, numbers with what they count, a total only where the report has one, targets not as loot, attempts not as successes, the publisher's
 * certainty neither stronger nor weaker, who found it.
 */
final class CDCA_C2_Investigation {
 public const BRIEF='cyberdat-content-investigation-brief/1';
 public const SNAPSHOT='cyberdat-content-investigation-snapshot/1';
 public const DOCUMENT='cyberdat-content-document/7';
 public const SECTIONS=['what_it_is','what_happened','how_attack_works','what_this_means','what_to_do','unknowns'];
 public const EXTENSION='vendor_investigation';
 private const SEASON=['spring'=>3,'summer'=>6,'autumn'=>9,'fall'=>9,'winter'=>12,'early'=>1,'mid'=>6,'late'=>10];
 private const WORD='[^\W\d_]';
 private static array $cache=[];

 public static function is(?stdClass $input): bool {return ($input->brief->schema??null)===self::BRIEF;}
 private static function p(): array {return CDCA_C2_Investigation_Source::policy();}
 private static function t(string $key): mixed {return self::p()['text'][$key];}
 private static function rx(string $key): string {return '~'.self::t($key).'~iu';}
 private static function hit(string $key,string $text): bool {return CDCA_C2_Investigation_Source::hit(self::t($key),$text);}
 private static function need(bool $ok,string $code,?string $field=null): void {if(!$ok){throw new CDCA_C2_Error($code,$field);}}

 // ---- words and sentences
 public static function words(string $text): array {preg_match_all("/".self::WORD."+(?:['’]".self::WORD."+)*|\d+(?:[.,]\d+)*/u",$text,$m);return $m[0];}
 private static function short(string $w): string {return mb_substr($w,0,5);}
 public static function stems(string $text): array {static $small=null;$small??=array_flip(self::t('small'));preg_match_all('/'.self::WORD.'{3,}/u',$text,$m);$out=[];foreach($m[0] as $w){$w=mb_strtolower($w);if(!isset($small[$w])){$out[]=self::short($w);}}return $out;}
 private static function set(string $text): array {return array_values(array_unique(self::stems($text)));}
 /** [[start, end]] in bytes. An abbreviation or an initial does not end a sentence. */
 private static function spans(string $text): array {
  $out=[];$start=0;preg_match_all('/[.!?]["”’)\]]*(?=\s+["“‘(\[]?[A-Z0-9])/u',$text,$m,PREG_OFFSET_CAPTURE);
  foreach($m[0] as [$end,$at]){$before=substr($text,$start,max(0,$at+1-$start));if($text[$at]==='.'&&preg_match('/(?:\b(?:U\.S|U\.K|E\.U|e\.g|i\.e|etc|vs|No|Inc|Corp|Ltd|Co|Dr|Mr|Ms|St|approx|Fig)|\b[A-Z])\.$/uD',$before)){continue;}
   $stop=$at+strlen($end);$out[]=[$start,$stop];preg_match('/^\s*/u',substr($text,$stop),$w);$start=$stop+strlen($w[0]);}
  if(preg_match('/\S/u',substr($text,$start))){$out[]=[$start,strlen(preg_replace('/\s+$/uD','',$text))];}return $out;
 }
 public static function sentences(string $text): array {return array_map(static fn($s)=>substr($text,$s[0],$s[1]-$s[0]),self::spans($text));}
 public static function bare(string $text): string {return trim(preg_replace('/\s*\[1\]/u','',$text));}

 // ---- the date of the events
 private static function month(string $name): int {return (int)array_search(ucfirst(strtolower($name)),self::t('months'),true)+1;}
 public static function dateText(string $iso): string {return (int)substr($iso,8,2).' '.self::t('months')[(int)substr($iso,5,2)-1].' '.substr($iso,0,4);}
 /** [[months, day], told, since] in order; dates after the report or long before it are none. */
 public static function dates(string $text,string $published): array {
  $now=(int)substr($published,0,4)*12+(int)substr($published,5,2)-1;$today=(int)substr($published,8,2);$most=self::p()['dates']['months_most'];$out=[];$M='('.implode('|',self::t('months')).')';
  $add=static function(int $month,string $year,string $told,bool $since,int $day=0)use(&$out,$now,$most,$today):void {$m=(int)$year*12+$month-1;if($now-$m>=0&&$now-$m<=$most&&!($m===$now&&$day>$today)){$out[$m.'|'.$day.'|'.$told.'|'.(int)$since]=[[$m,$day],$told,$since];}};
  $each=static function(string $pattern,callable $f)use(&$text):void {preg_match_all($pattern,$text,$rows,PREG_SET_ORDER|PREG_OFFSET_CAPTURE|PREG_UNMATCHED_AS_NULL);$cuts=[];foreach($rows as $r){$f(array_map(static fn($x)=>$x[0],$r));$cuts[]=[$r[0][1],strlen($r[0][0])];}foreach($cuts as [$a,$n]){$text=substr($text,0,$a).str_repeat(' ',$n).substr($text,$a+$n);}};
  $each('/\b(?:between|from) '.$M.'(?: (20\d\d))? (?:and|to|through|until) '.$M.' (20\d\d)\b/iu',static function($m)use($add):void {[,$a,$y,$b,$z]=$m;$a=ucfirst(strtolower($a));$b=ucfirst(strtolower($b));$add(self::month($a),$y??$z,$a.' '.($y??$z),false);$add(self::month($b),$z,$b.' '.$z,false);});
  $lead='(since |starting (?:in |on )?|beginning (?:in |on )?|from )?(?:in |on )?(?:at least )?(?:as early as )?(?:the )?';
  $each('/'.$lead.'\b(?:(early|mid|late)[ -])?'.$M.'(?: (\d{1,2})(?:st|nd|rd|th)?)?,? (?:of )?(20\d\d)\b/iu',static function($m)use($add):void {[,$since,$when,$month,$day,$year]=$m;$month=ucfirst(strtolower($month));$add(self::month($month),$year,($when!==null&&$when!==''?strtolower($when).' ':($day!==null&&$day!==''?$day.' ':'')).$month.' '.$year,$since!==null&&$since!=='',(int)$day);});
  $each('/'.$lead.'\b(\d{1,2}) '.$M.' (20\d\d)\b/iu',static function($m)use($add):void {[,$since,$day,$month,$year]=$m;$month=ucfirst(strtolower($month));$add(self::month($month),$year,$day.' '.$month.' '.$year,$since!==null&&$since!=='',(int)$day);});
  $each('/'.$lead.'\b(early|mid|late|spring|summer|autumn|fall|winter)[ -](?:of )?(20\d\d)\b/iu',static function($m)use($add):void {[,$since,$when,$year]=$m;$add(self::SEASON[strtolower($when)],$year,strtolower($when).' '.$year,$since!==null&&$since!=='');});
  // only a year: "Beginning in 2024", "in 2025 and 2026"
  $each('/\b(?:(since |starting in |beginning in |from )|(?:in|during|throughout) )(20\d\d)(?: and (20\d\d))?\b(?![\w-])/iu',static function($m)use($add):void {$m+=[null,null,null,null];$add(1,$m[2],$m[2],$m[1]!==null&&$m[1]!=='');if($m[3]!==null&&$m[3]!==''){$add(1,$m[3],$m[3],false);}});
  // "On December 8, attackers ...": a report leaves out the year when it is the present one: the last December 8 before the report
  $each('/\b(since |starting (?:in |on )?|beginning (?:in |on )?|from )?(?:(?:in|on|by|around|until) )?(?:the )?(?:(early|mid|late)[ -])?(?-i:'.$M.')(?: (\d{1,2})(?:st|nd|rd|th)?)?(?![\w’\'-])(?!,? (?:of )?20\d\d)/iu',static function($m)use($add,$published):void {[$all,$since,$when,$month,$day]=$m+[null,null,null,null,null];
   if(!preg_match('/^(?:since|starting|beginning|from|in|on|by|around|until|the|early|mid|late)\b/iu',$all)&&($day===null||$day==='')||(int)$day>31){return;}$n=self::month($month);$year=(int)substr($published,0,4);if([$n,$day!==null&&$day!==''?(int)$day:1]>[(int)substr($published,5,2),(int)substr($published,8,2)]){--$year;}
   $add($n,(string)$year,($when!==null&&$when!==''?strtolower($when).' ':($day!==null&&$day!==''?$day.' ':'')).$month.' '.$year,$since!==null&&$since!=='',(int)$day);});
  $out=array_values($out);usort($out,static fn($a,$b)=>$a[0]<=>$b[0]?:strcmp($a[1],$b[1])?:(int)$a[2]<=>(int)$b[2]);return $out;
 }
 private const PART=['early'=>1,'beginning of'=>1,'start of'=>1,'mid'=>2,'middle of'=>2,'late'=>3,'end of'=>3];
 /** [[year, month, day, part, senses]] of the dates a text names, each in the sense it has there: 'at' one day or month, 'start', 'end', 'from' and 'to' the ends of one period. 0: the text does not tell it. */
 public static function moments(string $text,string $published): array {
  $months=self::t('months');$M='('.implode('|',$months).')';$parts='((?i:early|mid|late|beginning of|start of|middle of|end of))';
  $text=preg_replace_callback('/\b(20\d\d)-(0[1-9]|1[0-2])-([0-3]\d)\b/u',static fn($m)=>(int)$m[3].' '.$months[(int)$m[2]-1].' '.$m[1],$text);
  $text=preg_replace_callback('/\b(Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Oct|Nov|Dec)t?\.?(?= \d)/u',static fn($m)=>array_values(array_filter($months,static fn($x)=>str_starts_with($x,$m[1])))[0],$text);
  $text=preg_replace('/\b'.$M.' (\d{1,2})( to | and | through | until |\s?[–—-]\s?)(\d{1,2})(?=[,.;)]|$| 20\d\d)/uD','$1 $2$3$1 $4',$text);      // "October 10-16, 2026"
  $text=preg_replace('/\b(\d{1,2})( to | and |\s?[–—-]\s?)(\d{1,2}) '.$M.'\b/u','$1 $4$2$3 $4',$text);
  $rows=[];$flags=PREG_SET_ORDER|PREG_OFFSET_CAPTURE|PREG_UNMATCHED_AS_NULL;$part=static fn($x)=>$x===null?0:self::PART[strtolower($x)];
  preg_match_all('/(?:\b'.$parts.'[ -])?(?:\b(\d{1,2})(?:st|nd|rd|th)? (?:of )?)?\b'.$M.'\b(?:[ -](\d{1,2})(?:st|nd|rd|th)?(?!\d|[.,:]\d))?(?:,? (?:of )?(20\d\d)\b)?/u',$text,$all,$flags);
  foreach($all as $m){$at=$m[0][1];$v=array_map(static fn($x)=>$x[0],$m)+[null,null,null,null,null,null];$day=(int)($v[2]??$v[4]??0);
   if($day>31||$v[3]==='May'&&!$day&&$v[5]===null&&$v[1]===null&&!preg_match('/\b(?:in|on|since|by|until|till|through|from|between|and|to|of|a|the|last|this|during|before|after)\s$/iuD',substr($text,0,$at))){continue;}
   $rows[]=[$at,$at+strlen($v[0]),(int)$v[5],self::month($v[3]),$day,$part($v[1])];}
  $taken=$rows;preg_match_all('/(?:\b'.$parts.'[ -]|(?<=\s)|^)(20\d\d)\b(?![\w-]|[.,]\d)/u',$text,$all,$flags);
  foreach($all as $m){$at=$m[2][1];if(array_filter($taken,static fn($x)=>$x[0]<=$at&&$at<$x[1])||$m[1][0]===null&&!preg_match('/\b(?:in|since|during|throughout|until|till|by|from|before|after|between|and|to|through|of|spring|summer|autumn|fall|winter)\s$/iuD',substr($text,0,$at))){continue;}
   $rows[]=[$m[0][1],$m[0][1]+strlen($m[0][0]),(int)$m[2][0],0,0,$part($m[1][0])];}
  sort($rows);$out=[];$first=false;$now=[(int)substr($published,5,2),(int)substr($published,8,2)];
  foreach($rows as $i=>[$a,$b,$year,$month,$day,$p]){$before=substr($text,0,$a);$after=substr($text,$b);$gap=isset($rows[$i+1])?substr($text,$b,max(0,$rows[$i+1][0]-$b)):'';$joined=$gap!==''&&self::hit('date_and',$gap);
   if(!$year&&$joined){$year=$rows[$i+1][2];}if(!$year){$year=(int)substr($published,0,4)-(([$month,$day?:1]<=>$now)<=0?0:1);}
   if($first){$senses=['to'];$first=false;}elseif($joined&&(self::hit('date_between',$before)||self::hit('date_to',$gap))){$senses=['from'];$first=true;}
   elseif(self::hit('date_since',$before)&&!self::hit('date_of',$before)){$senses=['start'];}elseif(self::hit('date_until',$before)){$senses=['end'];}
   else{$senses=['at'];if(self::hit('date_last',$before)||self::hit('date_last_after',$after)){$senses[]='end';}if(self::hit('date_first',$before)||self::hit('date_first_after',$after)){$senses[]='start';}}
   $out[]=[$year,$month,$day,$p,$senses];}
  return $out;
 }
 /** The date of a sentence is that of a fact, told as exactly or less exactly. */
 private static function within(array $said,array $known): bool {
  [$y,$m,$d,$p]=$said;[$ky,$km,$kd,$kp]=$known;if($y!==$ky||$m&&$m!==$km||$d&&$d!==$kd){return false;}
  return !$p||$p===$kp&&$m===$km||$kd&&$m&&$p===min(3,intdiv($kd-1,10)+1)||$km&&!$m&&$p===intdiv($km-1,4)+1;
 }
 /** A date of the attack comes from a fact, in the same sense: the start of something is not the day it happened, one period not the whole time. */
 private static function dateCode(string $sentence,array $facts,string $published): string {
  $said=self::moments($sentence,$published);if(!$said){return 'PASS';}$known=array_map(static fn($f)=>self::moments($f,$published),array_values($facts));
  foreach($said as $x){$sense=array_values(array_intersect(['start','end','from','to','at'],$x[4]))[0];
   foreach($known as $rows){foreach($rows as $i=>$k){if(in_array($sense,$k[4],true)&&self::within($x,$k)){continue 3;}
    if($sense==='at'&&$x[1]&&!$x[2]&&$k[4]===['from']&&($rows[$i+1][4]??[])===['to']&&self::within($x,$k)&&self::within($x,$rows[$i+1])){continue 3;}}}      // "in October" for "between October 10 and October 16"
   return 'DATE_NOT_IN_FACTS';}
  return 'PASS';
 }
 /** "In total" only when a fact calls this number the overall one. */
 private static function totalCode(string $sentence,array $facts,stdClass $pub): string {
  if(!self::hit('total_told',$sentence)){return 'PASS';}$values=static fn($x)=>array_column(self::numbers(self::withoutVoices($x,$pub)),0);$mine=$values($sentence);
  foreach($facts as $f){foreach(self::sentences($f) as $x){if(self::hit('total_known',$x)&&(!$mine||array_intersect($mine,$values($x)))){return 'PASS';}}}
  return 'TOTAL_NOT_IN_FACTS';
 }
 /** Whose investigation it is and when it was published. */
 public static function originLine(stdClass $snap): string {$s=$snap->sources[0];return strtr(self::p()['line'],['{publisher}'=>$s->publisher->name,'{published}'=>self::dateText($s->published_at)]);}
 public static function noAdvice(stdClass $snap): string {return str_replace('{publisher}',$snap->sources[0]->publisher->name,self::p()['no_advice']);}

 // ---- one sentence against its facts
 public static function advises(string $heading,string $text): bool {return self::hit('advice_heading',$heading)||self::hit('advice_told',$text);}
 // ---- one attack
 private static function a(string $key,string $text): bool {return CDCA_C2_Investigation_Source::hit(self::p()['attack'][$key],$text);}
 /** The groups of attackers a text names, each with the names it says are the same one. */
 public static function groups(string $text): array {
  preg_match_all('~'.self::p()['attack']['group'].'~u',$text,$m,PREG_OFFSET_CAPTURE);$out=[];$last=null;
  foreach($m[0] as [$name,$at]){$between=$last===null?null:substr($text,$last,$at-$last);
   if($between!==null&&self::a('same_group',$between)&&mb_strlen($between)<=60&&!preg_match('/[.;]\s/u',$between)){$out[count($out)-1][$name]=true;}else{$out[]=[$name=>true];}$last=$at+strlen($name);}
  $joined=[];foreach($out as $g){foreach($joined as $i=>$x){if(array_intersect_key($x,$g)){$g+=$x;unset($joined[$i]);}}$joined[]=$g;}return array_values($joined);
 }
 /** Is this sentence of the report about the attack of these attackers? $who: the names of their group, empty when nobody named it. */
 public static function attackCode(string $text,array $who): string {
  if(self::a('other_case',$text)){return 'OTHER_ATTACK';}$found=self::groups($text);return count($found)>1||$who&&$found&&!array_intersect_key($found[0],$who)?'OTHER_ATTACK':'PASS';
 }
 private static function groupNames(stdClass $attack,array $facts): array {
  $who=[];foreach(self::groups($attack->who.' . '.$attack->name) as $g){$who+=$g;}for($i=0;$i<3;++$i){foreach($facts as $f){foreach(self::groups($f) as $g){if(array_intersect_key($g,$who)){$who+=$g;}}}}return $who;
 }
 public static function factText(stdClass $f): string {return implode(' ',array_map(static fn($p)=>$p->text,$f->parts));}
 private static function voiced(string $text,stdClass $pub): bool {foreach($pub->voices as $v){if(preg_match('/(?<!\w)'.preg_quote($v,'/').'(?!\w)(?! [A-Z])/u',$text)){return true;}}return false;}
 private static function withoutVoices(string $text,stdClass $pub): string {return preg_replace_callback('/'.implode('|',array_map(static fn($v)=>'(?<!\w)'.preg_quote($v,'/').'(?!\w)',$pub->voices)).'/u',static fn($m)=>str_repeat('X',mb_strlen($m[0])),$text);}
 /** [[value, what is counted, about-class]]. $named: a text whose names with a number ("Microsoft 365") are names, not numbers. */
 private static function numbers(string $text,string $named=''): array {
  $names=self::t('number_words');preg_match_all('/\d+(?:[.,]\d+)*%?|'.self::WORD.'+/u',$text,$m,PREG_OFFSET_CAPTURE);$toks=[];foreach($m[0] as [$w,$a]){$toks[]=[$w,$a,$a+strlen($w)];}
  $digit=static fn(string $w)=>preg_match('/^\d/u',$w)===1;$low=static fn($t)=>mb_strtolower($t[0]);$out=[];$i=0;$n=count($toks);$small=array_flip(self::t('small'));$units=self::t('units');
  while($i<$n){[$w,$a]=$toks[$i];$v=$digit($w)?rtrim(str_replace(',','',$w),'.'):($names[mb_strtolower($w)]??null);
   // "C2", "UNC7017", "Storm-3429": part of a name; "Microsoft 365" when the report has exactly this name
   if($v!==null&&$digit($w)){$front=substr($text,0,$a);if(preg_match('/[^\W\d_]$|[A-Z]\w*-$/uD',$front)&&!preg_match('/\b(?:mid|early|late|pre|post)-$/iuD',$front)||$named!==''&&preg_match('~'.self::t('name_number').'~iuD',$front,$x)&&str_contains($named,$x[0].$w)){$v=null;}}
   if($v===null){++$i;continue;}
   $values=[$v];$j=$i+1;while($j<$n&&isset($names[$low($toks[$j])])&&!$digit($toks[$j][0])&&trim(substr($text,$toks[$j-1][2],$toks[$j][1]-$toks[$j-1][2]))===''){$values[]=$names[$low($toks[$j])];++$j;}
   $after=array_slice($toks,$j,6);if(preg_match('/[.;:]\s/u',substr($text,$toks[$j-1][2]),$s,PREG_OFFSET_CAPTURE)){$limit=$toks[$j-1][2]+$s[0][1]+1;$after=array_values(array_filter($after,static fn($t)=>$t[1]<$limit));}
   $lead=mb_substr(substr($text,0,$a),-28);$about=null;
   if(preg_match('/([>~<≈])\s?\$?$/uD',$lead,$s)){$about=['>'=>'more','<'=>'most'][$s[1]]??'about';}
   elseif(substr($text,$toks[$i][2],1)==='+'){$about='more';}
   else{$end=mb_strlen(preg_replace('/\s+$/uD','',$lead))-(preg_match('/\ban? $/uD',$lead)?3:0);foreach(self::t('about') as [$k,$r]){preg_match_all('~'.$r.'~iu',$lead,$q,PREG_OFFSET_CAPTURE);foreach($q[0] as [$x,$at]){if(mb_strlen(substr($lead,0,$at+strlen($x)))>=$end){$about=$k;break 2;}}}}
   $noun=[];foreach($after as $t){$x=$low($t);if((mb_strlen($x)>2||in_array($x,$units,true))&&!isset($small[$x])&&!isset($names[$x])){$noun[]=$x;}}$out[]=[implode(' ',$values),$noun,$about];$i=$j;}
  return $out;
 }
 /** What a counted word is: organisations, devices, countries, attempts, people and accounts ... or null. */
 private static function group(string $w): ?int {static $g=null;if($g===null){$g=[];foreach(self::t('same') as $i=>$row){foreach($row as $x){$g[$x]=$i;}}}foreach([$w,str_ends_with($w,'s')?substr($w,0,-1):'',str_ends_with($w,'es')?substr($w,0,-2):'',str_ends_with($w,'ies')?substr($w,0,-3).'y':''] as $x){if(isset($g[$x])){return $g[$x];}}return null;}
 private static function counts(array $a,array $b): bool {
  if(!$a||!$b){return true;}$same=static fn(array $xs)=>array_map([self::class,'short'],array_filter($xs,static fn($x)=>self::group($x)===null));$groups=static fn(array $xs)=>array_filter(array_map([self::class,'group'],$xs),static fn($x)=>$x!==null);
  $first=self::group($a[0]);if($first!==null){return in_array($first,$groups($b),true);}
  return (bool)array_intersect($same(array_slice($a,0,3)),$same($b))||(bool)array_intersect($groups(array_slice($a,0,4)),$groups($b));
 }
 private static function size(string $v): float {$n=1.0;foreach(explode(' ',$v) as $x){$n*=preg_match('/^\d/u',$x)?(preg_match('/^\d{1,12}(?:\.\d{1,6})?%?$/uD',$x)?(float)rtrim($x,'%'):0):(self::t('magnitude')[$x]??self::t('vague')[$x]??1);}return $n;}
 private static function numberCode(string $sentence,array $facts,stdClass $pub,string $named=''): string {
  $vague=self::t('vague');$have=[];foreach($facts as $f){$have=array_merge($have,self::numbers(self::withoutVoices($f,$pub),$named));}
  foreach(self::numbers(self::withoutVoices($sentence,$pub),$named) as [$v,$noun,$about]){$same=array_filter($have,static fn($x)=>$x[0]===$v);if($same&&preg_match('/^20\d\d$/uD',$v)){continue;}
   if(!$same&&isset($vague[$v])&&array_filter($have,static fn($x)=>self::size($x[0])>=$vague[$v]&&self::counts($noun,$x[1]))){continue;}
   if(!$same){return 'NUMBER_NOT_IN_FACTS';}$same=array_filter($same,static fn($x)=>self::counts($noun,$x[1]));if(!$same){return 'NUMBER_OF_SOMETHING_ELSE';}
   if(!array_filter($same,static fn($x)=>$x[2]===$about||($x[2]==='about'&&$about==='almost')||($x[2]==='almost'&&$about==='about'))){return 'NUMBER_ROUNDED';}}
  return 'PASS';
 }
 /** [[level, stems it speaks about]] of the uncertain parts of a text. */
 private static function scopes(string $text): array {
  $out=[];$taken=[];$stated=self::hit('stated',$text);
  foreach(self::t('certain') as [$k,$r]){preg_match_all('~'.$r.'~iu',$text,$m,PREG_OFFSET_CAPTURE);foreach($m[0] as [$word,$at]){
   foreach($taken as [$a,$b]){if($a<=$at&&$at<$b){continue 2;}}if($stated&&preg_match('~^(?:'.self::t('generic').')~iu',$word)&&!self::hit('stated',$word)){continue;}
   $taken[]=[$at,$at+strlen($word)];$rest=substr($text,$at+strlen($word));$span=preg_match(self::hit('open_end',$word)?'/[;:]|\. /u':'/[,;:]|\. | but | although /u',$rest,$c,PREG_OFFSET_CAPTURE)?substr($rest,0,$c[0][1]):$rest;
   if(count(self::set($span))<2){$parts=preg_split('/[,;:]|\. /u',substr($text,0,$at));$span=end($parts).' '.$span;}
   $out[]=[$k,self::set($span)];}}
  return $out;
 }
 private static function certaintyCode(string $sentence,array $facts,stdClass $pub): string {
  $mine=self::set(preg_replace('/'.implode('|',array_map(static fn($v)=>preg_quote($v,'/'),$pub->voices)).'/u',' ',$sentence));$said=[];foreach(self::t('certain') as [$k,$r]){if(preg_match('~'.$r.'~iu',$sentence)){$said[]=$k;}}
  $doubts=[];$plain=[];foreach($facts as $f){$s=self::scopes($f);if($s){$doubts=array_merge($doubts,$s);}else{$plain=array_merge($plain,self::stems($f));}}
  foreach($doubts as [$k,$scope]){$only=array_diff($scope,$plain);$hit=array_intersect($only,$mine);if($hit&&count($hit)>=(count($only)<3?1:2)&&count(array_intersect($scope,$mine))>=.34*count($scope)&&!in_array($k,$said,true)){return 'CERTAINTY_CHANGED';}}
  // a "likely" of its own needs a fact that is as uncertain about the same thing
  if($facts&&self::hit('weaker',$sentence)){foreach(self::scopes($sentence) as [$k,$scope]){if(!$scope){continue;}
   if(!array_filter($doubts,static fn($d)=>$d[0]===$k&&array_intersect($scope,$d[1]))&&!array_filter($facts,static fn($f)=>self::hit('ability',$f)&&array_intersect($scope,self::stems($f)))){return 'CERTAINTY_CHANGED';}}}
  return 'PASS';
 }
 private static function namesCode(string $sentence,string $source): string {
  $free=array_flip(array_merge(self::t('names_free'),self::t('months')));preg_match_all("/(?<![\w’'-])[A-Z][\w’'&.-]*\w|(?<![\w’'-])[A-Z](?!\w)/u",$sentence,$m,PREG_OFFSET_CAPTURE);
  foreach($m[0] as [$name,$at]){$before=substr($sentence,0,$at);$head=!preg_match('/[\w,;)”"]\s*$/uD',$before)||preg_match('/[.!?:]["”]?\s*$/uD',$before);
   foreach(preg_split('~[-/&]~u',preg_replace("/['’]s?$/uD",'',$name)) as $w){
    if($w===''||!preg_match('/^\p{Lu}/u',$w)||isset($free[$w])||isset($free[rtrim($w,'s')])){continue;}$rest=mb_substr($w,1);
    if($head&&($rest===''||mb_strtolower($rest)===$rest&&preg_match('/\p{Ll}/u',$rest))){continue;}
    if(!preg_match('/(?<!\w)'.preg_quote(rtrim($w,'.'),'/').'(?:s|es)?(?!\w)/u',$source)&&!preg_match('/(?<!\w)'.preg_quote(preg_replace('/s$/uD','',$w),'/').'(?!\w)/u',$source)){return 'UNKNOWN_NAME';}}}
  return 'PASS';
 }
 private static function line(string $text): string {preg_match_all('/\w+/u',mb_strtolower($text),$m);return ' '.implode(' ',$m[0]).' ';}
 private static function copied(string $sentence,string $line,int $run): bool {preg_match_all('/\w+/u',mb_strtolower($sentence),$m);for($i=0;$i+$run<=count($m[0]);++$i){if(str_contains($line,' '.implode(' ',array_slice($m[0],$i,$run)).' ')){return true;}}return false;}
 private static function texts(stdClass $snap): array {
  $s=$snap->sources[0];$key=$s->text_sha256.'|'.$s->url;if((self::$cache['key']??null)!==$key){$all=[$s->title,...$s->publisher->voices];foreach($s->fragments as $b){$all[]=$b->heading.' '.$b->text;}
   self::$cache=['key'=>$key,'text'=>implode(' ',$all),'line'=>self::line(implode(' ',array_map(static fn($b)=>$b->text,$s->fragments)))];}return self::$cache;
 }
 /** [[text, 'done' | 'tried' | null]] of a fact: what succeeded and what was only tried. "..., including two think tanks" goes on with what stands before. */
 private static function clauses(string $fact): array {
  $out=[];$last=null;foreach(preg_split('/[;,:]\s+|[.!?]\s+|\s(?:and|but|while|whereas|then)\s/u',$fact) as $c){if(trim($c)===''){continue;}
   $sure=self::hit('theft_told',$c)||self::hit('breach_told',$c)||self::hit('demand_done',$c);$last=self::hit('attempt',$c)&&!$sure?'tried':($sure||self::hit('theft_done',$c)||self::hit('breach_done',$c)?'done':$last);$out[]=[$c,$last];}
  return $out;
 }
 /** An attempt told as a success: "victims", "stole", "demanded" only when a fact says so about the same people or things. */
 private static function outcomeCode(string $sentence,array $facts,string $kind): string {
  $any=static fn(callable $x)=>(bool)array_filter($facts,$x);if(self::hit('demand_told',$sentence)&&!$any(static fn($f)=>self::hit('demand_done',$f))){return 'ATTEMPT_AS_DONE';}
  preg_match_all(self::rx('damage_told'),$sentence,$m);foreach($m[0] as $w){$w=self::short(mb_strtolower($w));if(!$any(static fn($f)=>str_contains(mb_strtolower($f),$w))){return 'ATTEMPT_AS_DONE';}}
  if($kind==='scene'||!self::hit('victim_told',$sentence)&&!self::hit('breach_told',$sentence)&&!self::hit('theft_told',$sentence)||self::hit('attempt',$sentence)){return 'PASS';}
  $mine=array_diff(self::set($sentence),['victi','attac','inclu','organ','compa']);$best=0;$rows=[];foreach($facts as $f){foreach(self::clauses($f) as [$c,$s]){$n=count(array_intersect($mine,self::set($c)));$rows[]=[$n,$s];$best=max($best,$n);}}
  return $best>0&&!array_filter($rows,static fn($x)=>$x[0]===$best&&$x[1]!=='tried')?'ATTEMPT_AS_DONE':'PASS';
 }
 /** Where the names of an article may come from: the facts of its attack, the title and the publisher. A name only another attack has is a foreign one. */
 private static function knownText(stdClass $snap,array $facts,stdClass $attack): string {$s=$snap->sources[0];return implode(' ',[$s->title,...$s->publisher->voices,$attack->name,$attack->who,$attack->whom,...array_values(array_map([self::class,'factText'],$facts))]);}
 /** $facts: the literal texts this sentence rests on. $kind: fact, advice (no finding, so not compared for certainty), scene. */
 public static function sentenceCode(string $sentence,array $facts,stdClass $snap,string $kind='fact',?string $known=null): string {
  ['text'=>$src,'line'=>$line]=self::texts($snap);$src=$known??$src;$pub=$snap->sources[0]->publisher;$any=static fn(string $key,array $xs)=>(bool)array_filter($xs,static fn($f)=>self::hit($key,$f));
  if(self::hit('denied',$sentence)){return 'ACTIVE_CONTENT';}
  if($kind!=='scene'?self::hit('voice',$sentence):preg_match('/\b(?:our|ours|we)\b/iu',$sentence)===1){return 'OUR_VOICE';}
  if(self::hit('code',$sentence)){return 'CODE_NAME_IN_PROSE';}
  $code=self::namesCode($sentence,$src);if($code!=='PASS'){return $code;}
  if(self::copied($sentence,$line,self::p()['story']['copied_words'])){return 'SOURCE_COPIED';}
  foreach(self::t('motives') as [,$r]){if(preg_match('~'.$r.'~iu',$sentence)&&!preg_match('~'.$r.'~iu',$src)){return 'CLAIM_UNSUPPORTED';}}
  $numbers=self::numbers(self::withoutVoices($sentence,$pub),$src);
  if(!$facts){if(self::moments($sentence,$snap->sources[0]->published_at)){return 'DATE_NOT_IN_FACTS';}if($numbers&&$kind!=='scene'){return 'NUMBER_NOT_IN_FACTS';}return self::hit('event_told',$sentence)||self::hit('theft_told',$sentence)||$kind!=='scene'&&self::voiced($sentence,$pub)?'CLAIM_UNSUPPORTED':'PASS';}
  if($kind!=='scene'){$code=self::numberCode($sentence,$facts,$pub,$src);if($code!=='PASS'){return $code;}}
  $code=self::dateCode($sentence,$facts,$snap->sources[0]->published_at);if($code==='PASS'){$code=self::totalCode($sentence,$facts,$pub);}if($code!=='PASS'){return $code;}
  $told=$kind==='advice'&&$any('at_risk',$facts)?preg_replace(self::rx('stolen_things'),' ',$sentence):$sentence;$denied=self::hit('negated',$sentence)&&$any('negated',$facts);if(!$denied&&self::hit('theft_told',$told)&&!$any('theft_done',$facts)){return 'TARGET_AS_STOLEN';}
  if($kind==='fact'&&self::hit('breach_told',$sentence)){$have=array_unique(array_column($numbers,0));$vague=self::t('vague');
   $single=array_merge(...array_map([self::class,'sentences'],array_values($facts)));$counted=array_filter($single,static function($f)use($have,$vague,$pub){foreach(self::numbers(self::withoutVoices($f,$pub)) as [$v]){if(in_array($v,$have,true)){return true;}foreach($have as $w){if(isset($vague[$w])&&self::size($v)>=$vague[$w]){return true;}}}return false;});
   if(!$any('breach_done',$counted?:$facts)){return 'TARGET_AS_STOLEN';}}
  if($kind==='advice'){return 'PASS';}
  if(!$denied){$code=self::outcomeCode($sentence,$facts,$kind);if($code!=='PASS'){return $code;}}
  $plain=self::withoutVoices($sentence,$pub);if(self::hit('group_told',$plain)&&!$any('group_known',$facts)&&!array_filter($facts,static fn($f)=>preg_match('~'.self::p()['attack']['group'].'~u',$f)===1)){return 'CLAIM_UNSUPPORTED';}
  if($kind==='fact'){$code=self::certaintyCode($sentence,$facts,$pub);if($code!=='PASS'){return $code;}}
  if($kind!=='scene'&&self::hit('origin',$sentence)&&self::hit('actor',$plain)){if(!$any('origin',$facts)){return 'CLAIM_UNSUPPORTED';}if(!self::voiced($sentence,$pub)){return 'NOT_ATTRIBUTED';}
   $sure=array_filter($facts,static fn($f)=>self::hit('origin',$f)&&!array_filter(self::scopes($f),static fn($x)=>in_array($x[0],['likely','possible'],true)));
   if(!$sure&&!array_filter(self::t('certain'),static fn($x)=>CDCA_C2_Investigation_Source::hit($x[1],$sentence))){return 'CERTAINTY_CHANGED';}}
  return 'PASS';
 }

 // ---- the frozen report
 public static function subjectKey(string $url): string {return 'investigation:'.substr(hash('sha256',$url),0,40);}
 public static function textHash(array $fragments): string {return hash('sha256',implode("\n",array_map(static fn($b)=>((object)$b)->text,$fragments)));}
 /** $publishers: the owner's list; the single source is good only for a publisher that stands in it now. */
 public static function input(stdClass $input,?array $publishers=null): void {
  $b=$input->brief;$s=$input->evidence_snapshot;self::need($b->schema===self::BRIEF&&$s->schema===self::SNAPSHOT&&$b->topic_type==='investigation'&&$s->topic->type==='investigation','INVALID_SCHEMA');
  $same=static fn($x,$y)=>CDCA_C2_JSON::canonical($x)===CDCA_C2_JSON::canonical($y);self::need($s->policy===self::p()['policy']&&$same($b->target,$s->scope->target)&&$b->subject===$s->topic->title,'INPUT_CHANGED');self::need(count($s->sources)===1,'SOURCE_ORIGIN_INVALID');
  $src=$s->sources[0];$pub=$src->publisher;self::need($src->role==='vendor_investigation'&&$src->content_truncated===false&&$pub->id===$s->topic->publisher_id&&$pub->id===$b->target->publisher_id,'SOURCE_ORIGIN_INVALID');
  self::need(str_starts_with($src->url,$pub->article_prefix)&&$src->url===$b->target->url&&!preg_match('~[?#%\\\\\s]|/\.\.?(?:/|$)~u',$src->url)&&str_starts_with($pub->article_prefix,'https://'),'SOURCE_URL_DENIED');
  self::need($src->title===$s->topic->title&&$s->topic->subject_key===self::subjectKey($src->url),'INPUT_CHANGED');
  if($publishers!==null){self::need((bool)array_filter($publishers,static fn($p)=>$same(CDCA_C2_JSON::object($p),$pub)),'SOURCE_URL_DENIED');}
  foreach($src->fragments as $i=>$f){self::need($f->id==='B'.($i+1),'INPUT_CHANGED');}self::need(hash_equals(self::textHash($src->fragments),$src->text_sha256),'INPUT_CHANGED');
  $cves=CDCA_C2_Investigation_Source::cves(implode(' ',array_map(static fn($f)=>$f->text,$src->fragments)).' '.$src->title);sort($cves);self::need($cves===$s->topic->mentioned_cves,'INPUT_CHANGED');
  self::need($b->gate->generation_allowed===true&&$b->gate->scope_approved===true,'EVIDENCE_INSUFFICIENT');
 }

 // ---- the article
 /** [[field, kind, text]] of everything a reader sees in the article. */
 public static function fields(stdClass $doc): array {$out=[['/hook','fact',$doc->hook],['/cover_line','fact',$doc->cover_line]];foreach(self::SECTIONS as $s){foreach($doc->{$s} as $i=>$p){$out[]=['/'.$s.'/'.$i.'/text',$p->kind,$p->text];}}foreach($doc->in_short??[] as $i=>$t){$out[]=['/in_short/'.$i,'fact',$t];}if(property_exists($doc,'attack_result')){$out[]=['/attack_result','fact',$doc->attack_result];}return $out;}
 /** What the page repeats in short. */
 private const SHORT=['cover_line','in_short','attack_result'];
 private static function told(string $field,string $kind,string $text): array {return $kind==='notice'?[]:(in_array($field,['/hook','/cover_line'],true)||str_starts_with($field,'/in_short/')?[self::bare($text)]:self::sentences(self::bare($text)));}
 public static function storyWords(stdClass $doc): int {$n=0;foreach(self::fields($doc) as [$f,,$t]){if(!in_array(explode('/',$f)[1],self::SHORT,true)){$n+=count(self::words(self::bare($t)));}}return $n;}
 private static function facts(stdClass $doc,stdClass $snap): void {
  $p=self::p()['facts'];$blocks=[];foreach($snap->sources[0]->fragments as $i=>$b){$blocks[$b->id]=[$i,$b];}$ok=static fn(bool $x,string $code='FACT_NOT_IN_EVIDENCE')=>self::need($x,$code,'/facts');$order=array_flip($p['roles']);$last=0;$texts=[];$story=[];
  foreach($doc->facts as $i=>$f){$ok($f->id==='F'.($i+1)&&$order[$f->role]>=$last);$last=$order[$f->role];$text=self::factText($f);$end=$blocks[$f->parts[count($f->parts)-1]->fragment_id][1]->heading??'';$ok($f->role==='advice'||!self::advises($end,$text));$at=null;
   foreach($f->parts as $q){$ok(isset($blocks[$q->fragment_id]));[$n,$b]=$blocks[$q->fragment_id];$t=$b->text;$len=mb_strlen($t);$ok($q->start>=0&&$q->start<$q->end&&$q->end<=$len&&mb_substr($t,$q->start,$q->end-$q->start)===$q->text);
    $spans=[[0,$len]];foreach(self::spans($t) as [$a,$z]){$spans[]=[mb_strlen(substr($t,0,$a)),mb_strlen(substr($t,0,$z))];}$ok(in_array([$q->start,$q->end],$spans,true));
    // one block, sentence after sentence, or the line that opens a list and its entries
    $ok($at===null||($n===$at[0]&&$q->start>=$at[1]&&trim(mb_substr($t,$at[1],$q->start-$at[1]))==='')||($n>$at[0]&&$n-$at[0]<=12&&str_ends_with(rtrim($f->parts[0]->text),':')));$at=[$n,$q->end];}
   $texts[]=$text;if($f->role!=='advice'){$story[]=$f->role;}}
  $attack=$doc->investigation->attack;$pub=$snap->sources[0]->publisher;$who=self::groupNames($attack,array_map([self::class,'factText'],array_filter($doc->facts,static fn($f)=>$f->role!=='advice')));
  foreach($doc->facts as $f){$text=self::factText($f);$ok(!CDCA_C2_Investigation_Source::pitch($text,(array)$pub),'CLAIM_UNSUPPORTED');$ok($f->attack===($f->role==='advice'?null:$attack->id),'OTHER_ATTACK');
   if($f->role!=='advice'){$ok(self::attackCode($text,$who)==='PASS','OTHER_ATTACK');}if($f->role==='when'){$ok(!self::a('statistic',$text),'EVENT_DATE_MISSING');}}
  $ok(count($story)>=$p['least']&&count($doc->facts)<=$p['most']&&!array_diff($p['required'],$story),'ARTICLE_EVIDENCE_INSUFFICIENT');$ok(count(array_unique($texts))===count($texts));
 }
 public static function provenance(stdClass $p,stdClass $g,int $now): void {
  $ok=static fn(bool $x)=>self::need($x,'INVALID_PROVENANCE');$same=static fn($a,$b)=>CDCA_C2_JSON::canonical($a)===CDCA_C2_JSON::canonical($b);$order=['plan'=>0,'draft'=>1,'verify'=>2,'repair'=>3];$models=[];foreach($g->allowed_models as $m){$models[$m->name]=$m->digest;}
  $calls=$p->calls;$n=count($calls);$ok($n>=3&&$n<=$g->max_calls&&$same($p->parameters,$g->parameters)&&$p->model===$g->allowed_models[0]->name&&$p->fallback_reason===null&&$p->scenario->path==='model'&&$p->scenario->repair_failures===[]);
  $start=strtotime($p->started_at);$end=strtotime($p->completed_at);$ok($start!==false&&$end!==false&&$start<=$end&&abs(($end-$start)*1000-$p->duration_ms)<=5000&&abs($now-$end)<=300);
  $known=true;$in=0;$out=0;$took=0;$last=0;$seen=[];
  foreach($calls as $i=>$c){$ok($c->index===$i+1&&$c->role===$c->stage&&(!isset($c->scope)||$c->scope==='/how_attack_works'&&$c->stage==='repair'&&$i+1===$n)&&isset($order[$c->stage])&&$order[$c->stage]>=$last&&$c->model===$p->model&&hash_equals($p->model_digest,$c->model_digest)&&hash_equals($models[$p->model],$c->model_digest)&&$same($c->parameters,$g->parameters));$last=$order[$c->stage];$seen[$c->stage]=true;$took+=$c->duration_ms;
   $ok($c->outcome==='ok'||isset($c->scope)||$c->outcome==='invalid_json'&&$i+1<$n&&$calls[$i+1]->stage===$c->stage);
   if($c->tokens->input===null){$known=false;}else{$ok($c->tokens->input<=$g->parameters->num_ctx&&$c->tokens->output<=$g->parameters->max_output_tokens);$in+=$c->tokens->input;$out+=$c->tokens->output;}}
  $ok(isset($seen['plan'],$seen['draft'],$seen['verify'])&&$took<=$p->duration_ms+1000&&$same($p->tokens,CDCA_C2_JSON::object($known?['input'=>$in,'output'=>$out,'unavailable_reason'=>null]:['input'=>null,'output'=>null,'unavailable_reason'=>'not_reported'])));
 }
 public static function document(stdClass $doc,stdClass $input): void {
  self::input($input);$snap=$input->evidence_snapshot;$src=$snap->sources[0];$pub=$src->publisher;$D=self::p()['story'];$inv=$doc->investigation;$same=static fn($a,$b)=>CDCA_C2_JSON::canonical(CDCA_C2_JSON::object(['v'=>$a]))===CDCA_C2_JSON::canonical(CDCA_C2_JSON::object(['v'=>$b]));
  self::need($doc->schema===self::DOCUMENT&&$doc->topic_type==='investigation'&&$inv->publisher===$pub->name&&$inv->title===$src->title&&$inv->url===$src->url&&$inv->published_at===$src->published_at,'TARGET_MISMATCH','/investigation');
  self::facts($doc,$snap);$facts=[];foreach($doc->facts as $f){$facts[$f->id]=$f;}
  foreach($D['required_sections'] as $s=>$code){self::need((bool)$doc->{$s},$code,'/'.$s);}
  // who found it and when it was published: written by code, never left out
  $first=$doc->what_happened[0];self::need($first->kind==='notice'&&$first->text===self::originLine($snap).' [1]','NOT_ATTRIBUTED','/what_happened/0/text');
  $used=[];foreach($doc->facts as $f){foreach($f->parts as $q){$used[$q->fragment_id]=true;}}$ids=array_values(array_filter(array_map(static fn($b)=>$b->id,$src->fragments),static fn($id)=>isset($used[$id])));
  self::need(count($doc->sources)===1&&$doc->sources[0]->number===1&&$doc->sources[0]->source_id===$src->id&&$doc->sources[0]->fragment_ids===$ids,'CITATION_NUMBERING','/sources');
  $bind=[];foreach($doc->attributions as $a){$key=$a->field.'#'.$a->sentence;self::need(!isset($bind[$key])&&$a->fact_ids&&count(array_unique($a->fact_ids))===count($a->fact_ids)&&!array_diff($a->fact_ids,array_keys($facts)),'CITATION_UNBOUND',$a->field);$bind[$key]=$a->fact_ids;}
  $known=self::knownText($snap,$doc->facts,$inv->attack);$loose=0;$bound=0;$seen=[];$kinds=['what_it_is'=>['explainer'],'what_this_means'=>['scene'],'what_happened'=>['notice','fact'],'what_to_do'=>['notice','fact']];$advice=(bool)array_filter($facts,static fn($f)=>$f->role==='advice');
  foreach(self::fields($doc) as [$field,$kind,$text]){$sec=explode('/',$field)[1];self::need(in_array($kind,$kinds[$sec]??['fact'],true),'INVALID_SCHEMA',$field);
   if($kind==='notice'){self::need($field==='/what_happened/0/text'||$field==='/what_to_do/0/text'&&count($doc->what_to_do)===1&&!$advice&&$text===self::noAdvice($snap).' [1]','INVALID_SCHEMA',$field);continue;}
   self::need($kind==='fact'?substr_count($text,'[')===1&&str_ends_with($text,' [1]'):!str_contains($text,'['),'CITATION_SYNTAX',$field);
   foreach(self::told($field,$kind,$text) as $i=>$s){$key=$field.'#'.$i;$seen[$key]=true;$ids=$bind[$key]??[];$mine=array_map(static fn($x)=>self::factText($facts[$x]),$ids);
    $code=self::sentenceCode($s,$mine,$snap,$kind==='scene'?'scene':($sec==='what_to_do'?'advice':'fact'),$known);self::need($code==='PASS',$code,$field);
    if($kind==='fact'&&$sec!=='hook'&&!in_array($sec,self::SHORT,true)){++$bound;if(!$mine){++$loose;}}
    if(in_array($sec,['hook','in_short','attack_result'],true)){self::need((bool)$mine,'CLAIM_UNSUPPORTED',$field);}
    if($sec==='what_to_do'&&$mine){self::need((bool)array_filter($ids,static fn($x)=>$facts[$x]->role==='advice'),'CLAIM_UNSUPPORTED',$field);}}}
  self::need(!array_diff_key($bind,$seen),'ATTRIBUTION_FIELD','/attributions');self::need($loose<=$D['unbound_most']*$bound,'CLAIM_UNSUPPORTED','/attributions');
  // the part on the attack as three or four cards: the same sentences, each group under a title of its own words
  $items=$doc->how_attack_works;$cards=array_values(array_filter($items,static fn($p)=>property_exists($p,'title')));$n=count($cards);self::need(!$cards||$n>=$D['cards'][0]&&$n<=$D['cards'][1]&&$cards===array_slice($items,0,$n)&&!property_exists($doc,'attack_result'),'INVALID_SCHEMA','/how_attack_works');
  foreach($cards as $i=>$p){$at='/how_attack_works/'.$i.'/';$ids=[];foreach(self::told($at.'text','fact',$p->text) as $j=>$_){foreach($bind[$at.'text#'.$j]??[] as $x){$ids[$x]=true;}}$mine=array_map(static fn($x)=>self::factText($facts[$x]),array_keys($ids));$title=array_unique(self::stems($p->title));
   $code=str_contains($p->title,'[')?'CITATION_SYNTAX':(!$mine||count(array_intersect($title,self::stems($p->text)))*2<count($title)?'CLAIM_UNSUPPORTED':self::sentenceCode($p->title,$mine,$snap,'fact',$known));self::need($code==='PASS',$code,$at.'title');}
  foreach(['what_happened','how_attack_works','what_to_do','unknowns'] as $s){self::need(!$doc->{$s}||(bool)array_filter($doc->{$s},static fn($p)=>($p->kind==='fact'||$s==='what_to_do')&&self::voiced($p->text,$pub)),'NOT_ATTRIBUTED','/'.$s);}
  $scene=$doc->what_this_means;$n=count(self::words($scene[0]->text));self::need(count($scene)===1&&preg_match('~'.$D['opening'].'~u',$scene[0]->text)===1,'SCENARIO_TEXT_UNSUPPORTED','/what_this_means');self::need($n>=$D['scene_words'][0]&&$n<=$D['scene_words'][1],'SCENARIO_LENGTH','/what_this_means');
  $n=mb_strlen(self::bare($doc->hook));self::need($n>=$D['headline'][0]&&$n<=$D['headline'][1],'STYLE_HEADLINE','/hook');self::need(mb_strlen($doc->cover_line)<=$D['cover_line']&&!preg_match('/\d/u',self::bare($doc->cover_line)),'FIELD_TEXT_INVALID','/cover_line');
  foreach([$doc->cover->hook,...$doc->cover->scene_lines] as $i=>$t){self::need(preg_match("/^".self::WORD."(?:".self::WORD."|[ ,'’()-])*$/uD",$t)===1&&self::namesCode($t,$known)==='PASS','FIELD_TEXT_INVALID',$i===0?'/cover/hook':'/cover/scene_lines/'.($i-1));}
  $total=self::storyWords($doc);[$low,$high]=in_array($D['flag'],$doc->flags??[],true)?[$D['short_minimum'],$D['word_count'][0]-1]:$D['word_count'];self::need($total>=$low&&$total<=$high,'STORY_LENGTH','/');
 }
}
