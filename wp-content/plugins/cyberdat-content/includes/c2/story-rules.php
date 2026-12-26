<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
require_once __DIR__.'/identity-policy.php';
/** c2-story-derivation/7 (v2.5/story-rules.json): which passages prove a story, without a phrase list. Snapshots without the marker keep /1. */
final class CDCA_C2_Story_Rules {
 private static ?array $active=null;
 public static function data():array {static $d=null;if($d===null){$root=dirname(__DIR__,2).'/resources/c2/group/';$m=json_decode(file_get_contents($root.'manifest.json'),true,32,JSON_THROW_ON_ERROR);$sha=array_column($m['files'],'sha256','path')['story-rules.json']??'';CDCA_C2_Error::need(is_file($root.'story-rules.json')&&!is_link($root.'story-rules.json')&&hash_equals($sha,hash_file('sha256',$root.'story-rules.json')),'CAPACITY_UNAVAILABLE');$d=json_decode(file_get_contents($root.'story-rules.json'),true,32,JSON_THROW_ON_ERROR);}return $d;}
 public static function applies(stdClass $snapshot):bool {if(!property_exists($snapshot,'derivation_policy')){return false;}CDCA_C2_Error::need($snapshot->derivation_policy===self::data()['policy'],'UNSUPPORTED_PROTOCOL');return true;}
 public static function run(stdClass $snapshot,callable $f):mixed {$old=self::$active;self::$active=self::applies($snapshot)?self::data():null;try{return $f();}finally{self::$active=$old;}}
 public static function active():bool {return self::$active!==null;}
 private static function add(array $table,array $more):array {foreach($more as $k=>$v){$table[$k]=array_values(array_unique(array_merge($table[$k]??[],$v)));}return $table;}
 public static function claims():array {$c=CDCA_C2_Story::data('attribution-roles')['claims'];return self::$active===null?$c:self::add($c,self::$active['claims_added']);}
 public static function placeholderFields(array $fields):array {return self::$active===null?$fields:self::add($fields,self::$active['placeholder_roles_added']);}
 public static function anchors(string $claim,array $anchors):array {return self::$active!==null&&in_array($claim,self::$active['anchor_free_claims'],true)?[]:$anchors;}
 public static function omissionTopics():array {$t=CDCA_C2_Story::data('derivation-policy')['omission_topics'];return self::$active===null?$t:array_merge($t,self::$active['omission_topics_added']);}
 /** attack_mechanism cites a frozen description passage, a fix from CISA KEV its required action; a placeholder may add its own fragment. */
 public static function bound(stdClass $support,stdClass $a,stdClass $src):bool {
  $inside=static function(array $origins)use($a,$src):bool {$ids=[];foreach($origins as $o){if($o->source_id===$src->id){$ids=array_merge($ids,$o->fragment_ids);}}return (bool)array_intersect($a->fragment_ids,$ids);};
  if($a->claim==='attack_mechanism'){return $inside($support->mechanism_origins);}if($a->claim==='fix'&&$src->role==='cisa_kev'){return $inside($support->action_origins);}
  if($a->claim==='vulnerability_description'&&$src->role==='cisa_kev'){return (bool)array_filter($src->fragments,static fn($f)=>in_array($f->id,$a->fragment_ids,true)&&str_contains($f->locator,self::data()['kev_description_locator']));}return true;
 }
 public static function sentences(string $text):array {return array_values(array_filter(preg_split('/[.!?](?:\s+|$)|\n/u',$text),static fn($x)=>count(CDCA_C2_Story::words($x))>=3&&!preg_match('/^\s*note\b/iu',$x)));}
 private static function origins(stdClass $s,string $group,callable $admit):array {
  $sources=[];foreach($s->sources as $src){$sources[$src->id]=$src;}$out=[];
  foreach($s->article_support->{$group} as $u){$src=$sources[$u->source_id]??null;CDCA_C2_Error::need($src!==null&&$src->content_truncated===false,'ATTRIBUTION_ROLE');foreach($src->fragments as $f){if(in_array($f->id,$u->fragment_ids,true)){$admit($src,$f);$o=['source_id'=>$src->id,'fragment_ids'=>[$f->id]];if(!in_array($o,$out,true)){$out[]=$o;}}}}return $out;
 }
 public static function mechanismOrigins(stdClass $s):array {
  $roles=CDCA_C2_Story::data('derivation-policy')['mechanism_roles'];return self::origins($s,'attack_step_support',static function($src,$f)use($roles){CDCA_C2_Error::need(in_array($src->role,$roles,true),'ATTRIBUTION_ROLE');CDCA_C2_Error::need(mb_strlen($f->text)>=self::data()['description_min_length'],'EVIDENCE_INSUFFICIENT');});
 }
 public static function actionOrigins(stdClass $s):array {
  return self::origins($s,'action_support',static fn($src,$f)=>CDCA_C2_Error::need($src->role==='vendor_advisory'||($src->role==='cisa_kev'&&str_contains($f->locator,self::data()['kev_action_locator'])),'ATTRIBUTION_ROLE'));
 }
 /** The vendor says what the flaw is and nothing more: the description passages hold one sentence. */
 public static function undisclosed(stdClass $s,array $origins):bool {
  $seen=[];foreach($origins as $o){foreach($s->sources as $src){if($src->id!==$o['source_id']){continue;}foreach($src->fragments as $f){if(in_array($f->id,$o['fragment_ids'],true)){foreach(self::sentences($f->text) as $x){$seen[CDCA_C2_Story::norm(trim(preg_replace('/\s+/u',' ',$x)))]=true;}}}}}return count($seen)<=self::data()['attack_details']['undisclosed_max_sentences'];
 }
 // ---- who says what
 private static function parts(string $text):array {return array_values(array_filter(preg_split('/(?<=[.!?])(?:\s+|$)|\n/u',$text),static fn($x)=>trim($x)!==''));}
 private static function hit(string $pattern,string $text):bool {return preg_match('~'.$pattern.'~iu',$text)===1;}
 /** The first sentence of an official passage that says a fix exists, or null. */
 public static function fixStatement(string $text):?string {$r=self::data()['fix_statement'];foreach(self::parts($text) as $x){if(self::hit($r['pattern'],$x)&&!self::hit($r['denied'],$x)){return $x;}}return null;}
 /** The vendor no longer supports the product or plans no release: a patch in the source code is no fix a reader can install. */
 public static function fixWithdrawn(array $texts):bool {foreach($texts as $t){if(self::hit(self::data()['fix_statement']['withdrawn'],$t)){return true;}}return false;}
 /** act => actors whose own evidence carries it. CISA lists exploitation and sets the deadline; it never ships a fix. */
 public static function statementActors(stdClass $s):array {
  $t=self::data()['statements'];$kev=[];$vendor=[];foreach($s->sources as $x){if($x->content_truncated!==false){continue;}if($x->role==='cisa_kev'){$kev[]=$x;}elseif($x->role==='vendor_advisory'){foreach($x->fragments as $f){$vendor[]=$f->text;}}}
  $seen=false;$fix=(bool)$s->article_support->affected_rows;foreach($vendor as $text){$fix=$fix||self::fixStatement($text)!==null;foreach(self::parts($text) as $p){$seen=$seen||(self::hit($t['vendor_exploitation'],$p)&&!self::hit($t['vendor_exploitation_denied'],$p));}}
  $due=false;foreach($kev as $x){foreach($x->fragments as $f){$due=$due||str_contains($f->locator,'cisa_original.dueDate');}}return ['exploitation'=>array_merge($kev?['cisa']:[],$seen?['vendor']:[]),'fix'=>$fix?['vendor']:[],'deadline'=>$due?['cisa']:[]];
 }
 /** The act a sentence gives to the wrong party ("the developers confirmed" what only CISA lists), or null. */
 public static function statementMismatch(string $text,string $vendor,array $actors):?string {
  $t=self::data()['statements'];preg_match('/^\w+/u',$vendor,$first);$names=array_values(array_unique(array_merge([$vendor],mb_strlen($first[0]??'')>2?[$first[0]]:[])));usort($names,static fn($a,$b)=>mb_strlen($b)<=>mb_strlen($a));$names='(?:'.implode('|',array_map(static fn($n)=>preg_quote($n,'~'),$names)).')';
  $who=['vendor'=>'\b(?:'.$t['vendor'].$t['gap'].'|'.$names.$t['name_gap'].')','cisa'=>'\b'.$t['cisa'].$t['gap']];$by=['vendor'=>'\bby\s+(?:the\s+)?(?:'.$t['vendor'].'|'.$names.')\b','cisa'=>'\bby\s+(?:the\s+)?'.$t['cisa'].'\b'];
  foreach(self::parts(preg_replace('/\[[1-9][0-9]?\]/','',$text)) as $part){foreach(['vendor','cisa'] as $actor){
   if(!in_array($actor,$actors['exploitation'],true)&&self::hit($t['exploitation'].'\b',$part)&&(!self::hit($t['hypothetical'],$part)||self::hit($t['observed'],$part))&&(self::hit($who[$actor].$t['say'].'\b[^.]{0,160}?\b'.$t['exploitation'].'\b',$part)||self::hit('\b'.$t['say'].'\s+'.$by[$actor],$part))){return 'exploitation';}
   if(!in_array($actor,$actors['fix'],true)&&self::hit($who[$actor].$t['fix_verb'].'\b[^.]{0,80}?\b'.$t['fix_object'].'\b',$part)){return 'fix';}
   if(!in_array($actor,$actors['deadline'],true)&&self::hit($who[$actor].$t['deadline_verb'].'\b[^.]{0,100}?\b'.$t['deadline'],$part)){return 'deadline';}}}return null;
 }
 private static function cited(array $attrs,array $sources,array $roles,?string $claim=null):array {$out=[];foreach($attrs as $a){$src=$sources[$a->source_id]??null;if($src===null||!in_array($src->role,$roles,true)||($claim!==null&&$a->claim!==$claim)){continue;}foreach($src->fragments as $f){if(in_array($f->id,$a->fragment_ids,true)){$out[]=$f->text;}}}return $out;}
 /** Digits stay forbidden, except in the name of a directive written exactly as the cited CISA text writes it. */
 public static function maskDirectives(string $text,array $attrs,array $sources):string {
  if(self::$active===null){return $text;}$d=self::data()['directives'];$names=[];foreach(self::cited($attrs,$sources,['cisa_kev','cert_advisory']) as $t){preg_match_all('~'.$d['pattern'].'~u',$t,$m);foreach($m[0] as $n){$names[$n]=true;}}$names=array_keys($names);usort($names,static fn($a,$b)=>[mb_strlen($b),$a]<=>[mb_strlen($a),$b]);
  $blank=static fn($m)=>str_repeat(' ',mb_strlen($m[0]));$bare='(?![\w-])(?! [A-Z])';$numbers=[];foreach($names as $n){preg_match('~'.$d['number'].'~',$n,$k);$numbers[$k[0]]=true;$text=preg_replace_callback('~(?<![\w-])'.preg_quote($n,'~').($n===$k[0]?$bare:'(?![\w-])').'~u',$blank,$text);}
  foreach(array_keys($numbers) as $n){$text=preg_replace_callback('~(?<![\w-])'.preg_quote($n,'~').$bare.'~u',$blank,$text);}return $text;
 }
 /** "the fixed release guidance" for CISA's directive: every word that qualifies the guidance stands in the cited CISA text. */
 public static function directiveDistorted(string $text,array $attrs,array $sources):bool {
  $v=self::data()['directives'];$cited=self::cited($attrs,$sources,['cisa_kev'],'fix');if(!$cited){return false;}$known=[];foreach($cited as $t){preg_match_all('/[a-z]+/',CDCA_C2_Story::norm($t),$m);foreach($m[0] as $w){$known[$w]=true;}}
  preg_match_all("~((?:[\\w'’-]+ ){1,8})(?:".$v['nouns'].')\b~iu',preg_replace('/\{\{[a-z_]+\}\}/',' ',$text),$hits);
  foreach($hits[1] as $lead){foreach(array_reverse(preg_split('/\s+/u',trim($lead))) as $w){$w=preg_replace("/['’]s$/u",'',CDCA_C2_Story::norm($w));if(in_array($w,$v['stop'],true)||preg_match('/\d/u',$w)){break;}preg_match_all('/[a-z]+/',$w,$m);if(!in_array($w,$v['neutral'],true)&&array_diff($m[0],array_keys($known))){return true;}}}
  // ... and what the guidance is said to be about: "CISA guidance on the fixed release".
  preg_match_all("~\\b(?:".$v['nouns'].") (?:on|about|for|regarding) ((?:[\\w'’-]+ ?){1,8})~iu",$text,$hits);
  foreach($hits[1] as $about){$words=array_values(array_filter(array_map(static fn($w)=>preg_replace("/['’]s$/u",'',CDCA_C2_Story::norm($w)),preg_split('/\s+/u',trim($about))),static fn($w)=>!in_array($w,$v['stop'],true)));
   foreach(array_slice($words,0,3) as $w){if(preg_match('/\d/u',$w)){break;}preg_match_all('/[a-z]+/',$w,$m);if(!in_array($w,$v['neutral'],true)&&array_diff($m[0],array_keys($known))){return true;}}}return false;
 }
/** Names in capitals an official text writes exactly like this; for the scene and the explanations, which cite nothing. */
 private static function maskNames(string $text,stdClass $snap,?array $cited=null):string {
  $official=$cited??[];foreach($cited!==null?[]:$snap->sources as $s){if($s->role!=='cyberdat_context'&&$s->content_truncated===false){foreach($s->fragments as $f){$official[]=$f->text;}}}
  $held=[];$names=[];if($cited!==null){foreach($snap->fact_ledger as $f){if($f->kind!=='name'){continue;}foreach($f->aliases as $a){$names[CDCA_C2_Identity_Policy::norm($a)]=true;preg_match_all('~(?<!\w)'.preg_quote($a,'~').'(?!\w)~iu',$text,$k,PREG_OFFSET_CAPTURE);foreach($k[0] as [$x,$p]){$held[]=[$p,$p+strlen($x)];}}}}
  $text=preg_replace_callback('~'.self::data()['source_names']['pattern'].'~u',static function($m)use($official,$held,$names,$cited){if($cited!==null&&str_contains($m[0][0],' ')&&!isset($names[CDCA_C2_Identity_Policy::norm($m[0][0])])){foreach($official as $t){if(preg_match('~(?<![\w-])'.preg_quote($m[0][0],'~').'(?![\w-])~u',$t)===1){return preg_replace('/\S/u',' ',$m[0][0]);}}}$words=explode(' ',$m[0][0]);$out=[];$i=0;$at=$m[0][1];$own=[];foreach($words as $w){$hit=false;foreach($held as [$a,$b]){$hit=$hit||($a<=$at&&$at<$b);}$own[]=$hit;$at+=strlen($w)+1;}
   while($i<count($words)){$n=0;for($k=count($words)-$i;$k>0&&$n===0;$k--){if(in_array(true,array_slice($own,$i,$k),true)){continue;}$re='~(?<![\w-])'.preg_quote(implode(' ',array_slice($words,$i,$k)),'~').'(?![\w-])~u';foreach($official as $t){if(preg_match($re,$t)===1){$n=$k;break;}}}
    if($n===0){$out[]=$words[$i];$i++;continue;}foreach(array_slice($words,$i,$n) as $w){$out[]=str_repeat(' ',mb_strlen($w));}$i+=$n;}return implode(' ',$out);},$text,-1,$none,PREG_OFFSET_CAPTURE);if($cited!==null){return $text;}
  return preg_replace_callback('~'.self::data()['source_names']['small_numbers'].'~u',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$text);
 }
 /** Digits stay forbidden, except in a directive the cited CISA text names and in the exact name of the vendor or the product. */
 public static function mask(string $text,array $attrs,array $sources,stdClass $snap):string {
  $text=self::maskDirectives($text,$attrs,$sources);$t=$snap->scope->target;$names=array_values(array_unique(array_filter([$t->vendor.' '.$t->product,$t->product,$snap->story_support->product,$t->vendor],static fn($n)=>preg_match('/[0-9]/',$n)===1)));usort($names,static fn($a,$b)=>[mb_strlen($b),$a]<=>[mb_strlen($a),$b]);
  foreach($names as $n){foreach($snap->sources as $s){foreach($s->fragments as $f){if(str_contains($f->text,$n)){$text=preg_replace_callback('~(?<![\w-])'.preg_quote($n,'~').'(?![\w-])~u',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$text);continue 3;}}}}
  $names=[];foreach($snap->sources as $s){foreach($s->fragments as $f){preg_match_all('~'.self::data()['digit_names']['pattern'].'~u',$f->text,$m);foreach($m[0] as $n){$names[$n]=true;}}}$names=array_map('strval',array_keys($names));usort($names,static fn($a,$b)=>[mb_strlen($b),$a]<=>[mb_strlen($a),$b]);foreach($names as $n){$text=preg_replace_callback('~(?<![\w.-])'.preg_quote($n,'~').'(?![\w-]|\.\d)~u',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$text);}
  // The full name joins two frozen names ("Vercel Next.js"): it is what the target says, in every kind of text.
  $blank=static fn($m)=>str_repeat(' ',mb_strlen($m[0]));$text=preg_replace_callback('~(?<!\w)'.preg_quote(self::fullName($snap),'~').'(?!\w)~u',$blank,$text);
  if($attrs){$cited=[];foreach($attrs as $a){foreach($sources[$a->source_id]->fragments??[] as $f){if(in_array($f->id,$a->fragment_ids,true)){$cited[]=$f->text;}}}return self::maskNames($text,$snap,$cited);}
  return self::maskNames(preg_replace_callback('~(?<!\w)'.preg_quote($snap->story_support->product,'~').'(?!\w)~iu',$blank,$text),$snap);
 }

 // ---- sentences built from frozen facts
 public static function bare(string $text):string {return trim(preg_replace('/\s*\[[1-9][0-9]?\]/u','',$text));}
 public static function fullName(stdClass $snap):string {
  $t=$snap->scope->target;$p=$snap->story_support->product;$fold=static fn($x)=>CDCA_C2_Identity_Policy::norm($x);$first=preg_split('/\s+/u',$fold($t->vendor))[0];return str_starts_with($fold($p),$first)?$p:$t->vendor.' '.$p;
 }
 /** A step as a reader sees it: without link targets and empty lines. "[1]" of a setting is written \[1\], so that it is no citation. */
 public static function stepText(string $text):string {
  $v=self::data()['steps'];$text=preg_replace('~'.$v['wrap'].'~u',' ',$text);$lines=array_map(static function($l)use($v){$l=preg_replace('~'.$v['example'].'~iu','.',$l);$l=preg_replace('~'.$v['reference'].'~iu',' […]',preg_replace('/\s*\[\s*"[^"\]]*"\s*\]/u','',$l));$l=preg_replace_callback('~https?://([^\s<>"”)\]]*[^\s<>"”)\].,;:])~u',static fn($m)=>mb_strlen($m[1])<=120&&preg_match('~^[\w./\~-]+$~D',$m[1])===1?$m[1]:$v['link'],$l);$l=preg_replace('~'.$v['row_tail'].'~u','',rtrim($l));return trim(preg_replace('/\s+/u',' ',preg_replace('/\[([1-9][0-9]?)\]/u','\\\\[$1\\\\]',$l)));},explode("\n",$text));return implode("\n",array_filter($lines,static fn($l)=>$l!==''));
 }
 /** The vendor's words in the story: sentences in quotation marks, steps as a list, commands indented. No word is changed. */
 public static function quote(string $text):string {
  $v=self::data()['steps'];$rows=[];$state=null;$is=static fn(string $k,string $l,string $f='u')=>preg_match('~'.$v[$k].'~'.$f,$l)===1;
  foreach(explode("\n",self::stepText($text)) as $l){
   if($is('bullet',$l)){$rows[]=['li',preg_replace('~'.$v['bullet'].'~u','',$l)];$state='bullets';}
   elseif($is('number',$l)){$rows[]=['no',$l];$state='bullets';}
   elseif($state==='commands'&&$is('command',$l)){$rows[]=['code',$l];}
   elseif($state==='data'&&preg_match('/[.!?]$/uD',$l)===1&&count(CDCA_C2_Story::words($l))>=8){$rows[]=['p',$l];$state=null;}
   elseif(in_array($state,['steps','data'],true)&&$is('datum',$l)&&($state==='data'||preg_match('/[.!?]$/uD',$l)!==1)){$rows[]=['code',$l];$state='data';}
   elseif($state!==null&&$state!=='bullets'&&!str_ends_with($l,':')){$rows[]=['li',$l];}
   else{$rows[]=['p',$l];$state=null;}
   if(str_ends_with($l,':')){$state=$is('command_intro',$l,'iu')?'commands':'steps';}
  }
  if(count($rows)>1&&!array_filter($rows,static fn($r)=>$r[0]!=='p'||mb_strlen($r[1])>160||preg_match('/[.!?:]$/uD',$r[1])===1)){$named=(bool)array_filter($rows,static fn($r)=>preg_match('/^\p{Lu}/u',$r[1])===1);$rows=array_map(static fn($r)=>[$named&&$is('command',$r[1])?'code':'li',$r[1]],$rows);}
  if(count($rows)>2&&!array_filter($rows,static fn($r)=>$r[0]!=='p'||!$is('orders',$r[1]))){$rows=array_map(static fn($r)=>['li',$r[1]],$rows);}
  $out=[];foreach($rows as $i=>[$k,$l]){if($k!=='p'){$out[]=['li'=>'- ','no'=>'','code'=>'    '][$k].$l;}elseif($i>0&&$rows[$i-1][0]==='p'){$n=count($out)-1;$out[$n]=mb_substr($out[$n],0,-1)."\n".$l.'”';}else{$out[]='“'.$l.'”';}}
  return ($rows[0][0]!=='p'?"\n":' ').implode("\n",$out);
 }
 private static function listed(array $xs,string $last=' and '):string {$xs=array_values($xs);$end=array_pop($xs);return $xs?implode(', ',$xs).$last.$end:$end;}
 public static function dueDate(string $text):?string {return preg_match('/^([0-9]{4})-([0-9]{2})-([0-9]{2})$/D',trim($text),$m)===1&&(int)$m[2]>=1&&(int)$m[2]<=12?(int)$m[3].' '.self::data()['months'][(int)$m[2]-1].' '.$m[1]:null;}
 /** [cve, KEV source, listed on, fragment] of the exploited flaws of a bulletin group, the one to begin with first; [] for a single flaw. */
 public static function flaws(stdClass $snap):array {
  $v=self::data()['flaws'];$cs=$snap->bulletin_group->cves??[];$out=[];if(count($cs)<2){return [];}
  foreach($snap->sources as $src){if($src->role!=='cisa_kev'){continue;}$get=static function(string $x)use($src){foreach($src->fragments as $f){if(str_contains($f->locator,$x)){return $f;}}return null;};
   $id=null;$c=null;foreach($src->fragments as $x){if(str_contains($x->locator,'cisa_original.cveID')&&($m=CDCA_C2_Scope::cves($x->text))){$id=$x->id;$c=$m[0];break;}}$day=$get(self::data()['kev_date_locator']);$says=$get(self::data()['kev_description_locator']);
   if($c===null||!in_array($c,$cs,true)||$day===null||self::dueDate($day->text)===null||$says===null||isset($out[$c])){continue;}$out[$c]=[$c,$src,self::dueDate($day->text),$id,2*(int)self::hit($v['open'],$says->text)+(int)self::hit($v['strong'],$says->text)];}
  usort($out,static fn($a,$b)=>[$b[4],$a[0]]<=>[$a[4],$b[0]]);return $out;
 }
 /** Every sentence the frozen facts give, in the order of the story: key, section, claim, source_id, fragment_ids, options. */
 public static function codeLines(stdClass $snap):array {
  $d=self::data();$l=$d['lines'];$t=$snap->scope->target;$art=$snap->article_support;$values=['vendor'=>$t->vendor,'name'=>self::fullName($snap),'cves'=>self::listed(($snap->bulletin_group->cves??[])?:[$t->cve])];$out=[];
  $fill=static fn(array $texts,array $more=[])=>array_map(static fn($x)=>preg_replace_callback('/\{([a-zA-Z0-9]+)\}/',static fn($m)=>($more+$values)[$m[1]],$x),$texts);
  $line=static function(string $key,string $section,string $claim,string $source,array $fragments,array $options)use(&$out){$out[]=['key'=>$key,'section'=>$section,'claim'=>$claim,'source_id'=>$source,'fragment_ids'=>$fragments,'options'=>$options];};
  $find=static function(stdClass $src,string $locator):?stdClass {foreach($src->fragments as $f){if(str_contains($f->locator,$locator)){return $f;}}return null;};$c=$d['conditions'];
  $kev=static function(stdClass $src):?string {foreach($src->fragments as $x){if(str_contains($x->locator,'cisa_original.cveID')&&($v=CDCA_C2_Scope::cves($x->text))){return $v[0];}}return null;};
  $many=self::flaws($snap);$group=$snap->bulletin_group->cves??[];
  if($many){$every=count($many)===count($group);$names=array_column($many,0);sort($names,SORT_STRING);$line('flaws','what_happened','exploitation',$many[0][1]->id,[$many[0][3]],$fill($l[$every?'flaws':'flaws_some'],['count'=>$d['chronology']['numbers'][count($group)],'listed'=>self::listed($names),'lead'=>$many[0][0]]));
   foreach(array_slice($many,1) as [$c2,$src,$day,$id]){$says=$find($src,$d['kev_description_locator']);$line('flaw:'.$c2,'what_happened','exploitation',$src->id,[$id,$says->id],$fill($l['flaw'],['cve'=>$c2,'listed'=>$day,'text'=>str_replace('"','',trim(preg_replace('/\s+/u',' ',$says->text)))]));}}
  foreach($snap->sources as $src){$f=$src->role==='cisa_kev'?$find($src,$d['kev_ransomware_locator']):null;if($f!==null&&trim($f->text)==='Known'&&$kev($src)!==null){$line('ransomware','what_happened','exploitation',$src->id,[$f->id],$fill($l['ransomware'],['cve'=>$kev($src)]));break;}}
  $when=self::chronology($snap);if($when!==null){$line('chronology','what_happened','vulnerability_description',$when[0],[$when[1]],$fill($when[2],$when[3]));}
  foreach($snap->sources as $src){$f=isset($src->cna_record)&&(!$many||$src->cna_record->cve===$many[0][0])?$find($src,$c['locator']):null;if($f===null){continue;}
   $k=[];foreach(['AV','PR','UI'] as $g){foreach($c['source'][$g] as $v=>$x){if(!isset($k[$g])&&str_contains($f->text,$x)){$k[$g]=$v;}}}if(count($k)!==3){continue;}
   $openText=false;if($k['UI']==='N'){foreach($snap->sources as $x){if(!in_array($x->role,['vendor_advisory','cisa_kev'],true)){continue;}foreach($x->fragments as $y){$openText=$openText||(!str_contains($y->locator,'#template=')&&self::hit($c['user_in_text'],$y->text));}}}
   $local=$k['AV']==='L'&&$k['UI']==='R';$way=$fill([$local?$c['local_user']:$c['line']['AV'][$k['AV']]])[0];
   $line('conditions','what_this_means','vulnerability_description',$src->id,[$f->id],$fill($l['conditions'],['AV'=>$way,'needs'=>$local?$c['local_needs'][$k['PR']]:($openText?$c['alone'][$k['PR']]:$c['needs'][$k['PR'].$k['UI']])]));break;}
  foreach($snap->sources as $src){$f=$src->role==='cisa_kev'&&(!$many||$kev($src)===$many[0][0])?$find($src,$d['kev_description_locator']):null;if($f===null){continue;}$says=null;foreach(self::parts($f->text) as $x){if($says===null&&preg_match('~'.$d['setting_name'].'~u',$x)===1){$says=str_replace('"','',trim(preg_replace('/\s+/u',' ',$x)));}}
   if($says!==null&&!array_filter($art->step_support??[],static fn($u)=>str_contains($u->text,$says))){$line('setting','what_this_means','vulnerability_description',$src->id,[$f->id],$fill($l['setting'],['text'=>$says]));break;}}
  foreach($snap->sources as $src){if($src->role!=='cisa_kev'){continue;}foreach($src->fragments as $f){if(!array_filter($d['spread']['locators'],static fn($x)=>str_contains($f->locator,$x))||($says=self::spread($f))===null){continue;}$line('spread','what_this_means','vulnerability_description',$src->id,[$f->id],$fill($l[str_contains($f->locator,'notes')?'shared':'spread'],['text'=>$says]));break 2;}}
  $rows=$art->affected_rows;$steps=$art->step_support??[];$number='(?:[vV]|[A-Z]{1,3}\.?)?[0-9]+(?:\.[0-9]+)+(?:-[0-9][0-9.]*)?';
  if($rows){$fixed=[];$ids=[];$later=[];$moved=[];$kb=[];$parts=array_values(array_unique(array_map(static fn($r)=>$r->component,$rows)));$extra=static fn(string $x)=>preg_match('/\b(?:plug-?in|extension|add-?on|module|connector|agent)\b/iu',$x)===1;
   if(count(array_filter($parts,$extra))===count($parts)&&!$extra($values['name'])&&count($parts)<=6){$line('parts','what_happened','vulnerability_description',$rows[0]->source_id,array_values(array_unique(array_merge(...array_map(static fn($r)=>$r->fragment_ids,$rows)))),$fill($l['parts'],['parts'=>self::listed($parts)]));}
   foreach($rows as $r){$ids=array_merge($ids,$r->fragment_ids);if(self::upcoming($r->fixed)){$later[]=$r;continue;}if(preg_match('/^KB[0-9]{5,}$/D',$r->fixed)===1){$kb[]=$r;continue;}if(preg_match('/[0-9]/',$r->fixed)!==1){$moved[$r->fixed][]=$r;continue;}$xs=explode(', ',$r->fixed);if(array_filter($xs,static fn($x)=>preg_match('/^'.$number.'$/D',$x)!==1)){$xs=[$r->fixed];}$fixed=array_merge($fixed,$xs);}
   $by=array_fill_keys($parts,[]);foreach($rows as $r){if(!self::upcoming($r->fixed)&&preg_match('/^KB[0-9]{5,}$/D',$r->fixed)!==1&&preg_match('/[0-9]/',$r->fixed)===1){$by[$r->component][$r->fixed]=true;}}foreach($by as &$x){$x=array_map('strval',array_keys($x));sort($x,SORT_STRING);$x=implode("\n",$x);}unset($x);$alike=count(array_unique($by))===1;/* releases of different parts are no branches of one product */
   $own=self::otherProduct($snap,$parts);$own=$own===null?[]:['name'=>$own];
   $fixed=array_values(array_unique($fixed));$texts=count($fixed)===1?$fill($l['fix_one'],['releases'=>$fixed[0]]+$own):(count($fixed)>1&&count($fixed)<=4&&$alike?$fill($l['fix_many'],['releases'=>self::listed($fixed,' or ')]+$own):$fill($l[!$fixed&&$later?'fix_none':'fix_table'],$own));
   if(count(array_unique(array_map(static fn($r)=>$r->source_id,$rows)))===1){$line('fix','what_to_do','fix',$rows[0]->source_id,array_values(array_unique($ids)),array_map(static fn($x)=>$x."\n{{affected_table}}",$texts));
    foreach($later as $i=>$r){$out_of=preg_match('/'.$number.'/',$r->fixed,$m)===1?$m[0]:null;$line('later'.$i,'what_to_do','fix',$r->source_id,$r->fragment_ids,$fill($l[$out_of===null?'pending_open':(array_filter($steps,static fn($u)=>in_array($u->kind,['workaround','mitigation'],true))?'pending_row_now':'pending_row')],['branches'=>$r->vulnerable,'releases'=>$out_of??'']));}
    foreach($kb as $i=>$r){$line('kb'.$i,'what_to_do','fix',$r->source_id,$r->fragment_ids,$fill($l['kb_row'],['branches'=>$r->vulnerable,'kb'=>$r->fixed]));}
    $v0=$d['steps']['component_update'];foreach(array_keys($moved) as $i=>$x){$mine=$moved[$x];$line('moved'.$i,'what_to_do','fix',$rows[0]->source_id,array_values(array_unique(array_merge(...array_map(static fn($r)=>$r->fragment_ids,$mine)))),$fill($l[array_filter($steps,static fn($u)=>$u->kind==='note'&&self::hit($v0,$u->text))&&array_filter($steps,static fn($u)=>$u->kind==='howto')?'moved_component':'moved'],['branches'=>self::listed(array_map(static fn($r)=>$r->vulnerable,$mine)),'text'=>rtrim((string)$x,'.')]));}}}
  if(!$rows&&($part=self::onlyPart($values['name'],$steps))!==null){$line('parts','what_happened','vulnerability_description',$part[1]->source_id,$part[1]->fragment_ids,$fill($l['parts'],['parts'=>self::listed($part[0])]));}
  foreach($snap->sources as $src){$same=$src->cna_record->same_vulnerability??null;if($same){$line('also','what_to_do','fix',$src->id,[($find($src,'#template=cna-affected/1')??$src->fragments[0])->id],$fill($l['also'],['releases'=>self::listed($same->releases),'cve2'=>$same->cve]));}}
  foreach($snap->sources as $src){if($src->role!=='vendor_advisory'){continue;}$hit=null;foreach($src->fragments as $f){if($hit===null&&str_contains($f->locator,$d['source_fix']['locator'])&&str_contains($f->text,$d['source_fix']['line'])){$hit=$f;}}if($hit!==null&&!self::fixWithdrawn(array_map(static fn($x)=>$x->text,$src->fragments))){$line('source_fix','what_to_do','fix',$src->id,[$hit->id],$fill($l[in_array('spread',array_column($out,'key'),true)?'source_fix':'source_fix_only']));break;}}
  if(!$rows&&!array_filter($steps,static fn($u)=>in_array($u->kind,$d['look_up']['instead'],true)||($u->kind==='record'&&self::hit($d['look_up']['record'],$u->text)))&&!in_array('source_fix',array_column($out,'key'),true)){$from=null;$own=null;$texts=[];foreach($snap->sources as $x){if($x->role==='vendor_advisory'){if($from===null&&!isset($x->cna_record)){$from=$x;}$own??=$x;foreach($x->fragments as $f){$texts[]=$f->text;}}}$unknown=array_filter($snap->story_support->omissions,static fn($o)=>$o->fact_key==='fixed_versions')?'ask':($from===null?'ask_record':'look_up');$from??=$own;
   if($from!==null&&!self::fixWithdrawn($texts)){$line($unknown==='look_up'?'look_up':'ask','what_to_do','fix',$from->id,[$from->fragments[0]->id],$fill($l[$unknown]));}}
  $torn=self::disagree($steps);if($torn!==null){$line('disagree','what_to_do','fix',$torn[1]->source_id,$torn[1]->fragment_ids,$fill($l['disagree'],['release'=>$torn[0]]));}
  $v=$d['steps'];foreach($v['order'] as $kind){$n=0;foreach($steps as $u){if($u->kind!==$kind){continue;}$n++;$free=$kind==='record'&&preg_match('~'.$v['free'].'~u',$u->text)===1;$told=$kind==='record'&&!$rows&&self::hit($d['look_up']['fixed'],$u->text)&&!array_filter($steps,static fn($x)=>in_array($x->kind,['fix','builds'],true));
   if($kind==='builds'){$texts=$fill($l[$rows?'builds_more':'builds'],['builds'=>self::fixedBuilds($u->text)]);}elseif($kind==='fix'&&self::hit($v['boilerplate'],$u->text)){$texts=$fill($l['released']);}else{$say=self::quote($u->text);$use=$l[$free?'record_free':($told?'record_fix':$kind)];if($kind==='fix'){$use=$rows||$n>1?array_slice($l['fix'],2):(str_starts_with($say,"\n")?$l['fix_list']:array_slice($l['fix'],0,2));}if(in_array($kind,['mitigation','eol'],true)){$use=$n>1?array_slice($use,2):array_slice($use,0,2);}if($kind==='check'&&self::hit($v['trace'],$u->text)){$use=$l['check_trace'];}if($kind==='unfixed'&&array_filter($steps,static fn($x)=>in_array($x->kind,['workaround','mitigation'],true))){$use=$l['unfixed_now'];}
    $texts=$fill($use,in_array($kind,$v['fixed_wording'],true)?[]:['quote'=>$say]);}
   $line($u->id,!$free&&!$told&&in_array($kind,$v['means'],true)?'what_this_means':'what_to_do',$kind==='no_workaround'?'workaround':($free||$told?'fix':$v['claims'][$kind]),$u->source_id,$u->fragment_ids,$texts);}}
  foreach($snap->sources as $src){if($src->role!=='cyberdat_context'){continue;}foreach(['check_version','check_exposure','after_patching'] as $name){foreach($src->fragments as $f){if(($src->context_provenance->field_map->{$f->id}??null)===$name){$line('context_'.$name,'what_to_do','how_to_check',$src->id,[$f->id],$fill($l['context'][$name],['text'=>$f->text]));break;}}}}
  foreach($snap->sources as $src){if($src->role!=='cisa_kev'){continue;}$f=$find($src,$d['kev_due_locator']);$due=$f?self::dueDate($f->text):null;$cve=$kev($src);
   if($due!==null&&$cve!==null){$same=[];foreach($many as [$c2,$x]){$y=$find($x,$d['kev_due_locator']);if($y!==null&&trim($y->text)===trim($f->text)){$same[]=$c2;}}sort($same,SORT_STRING);if(count($same)>1){$cve=self::listed($same);}
    $line('cisa','what_to_do','fix',$src->id,[$f->id],$fill($l[strcmp(trim($f->text),substr($snap->created_at,0,10))<0?'cisa_past':'cisa'],['due'=>$due,'cve'=>$cve]));$first=$kev($src);
    foreach($many as [$c2,$x]){$y=$find($x,$d['kev_due_locator']);if(in_array($c2,$same,true)||$c2===$first||$y===null||self::dueDate($y->text)===null){continue;}$line('cisa:'.$c2,'what_to_do','fix',$x->id,[$y->id],$fill($l['cisa_more'],['cve'=>$c2,'due'=>self::dueDate($y->text)]));}break;}}
  foreach($snap->sources as $src){$f=$src->role==='cisa_kev'?$find($src,$d['kev_description_locator']):null;if($f===null){continue;}$says=[];foreach(self::parts($f->text) as $x){if(self::hit($d['eol_note']['pattern'],$x)){$says[]=str_replace('"','',trim(preg_replace('/\s+/u',' ',$x)));}}if($says){$line('eol_note','what_to_do','fix',$src->id,[$f->id],$fill($l['eol_note'],['text'=>implode(' ',$says)]));break;}}
  return $out;
 }
 /** The product as the cover can hold it: the whole name, or its first words when it is too long. */
 public static function coverName(string $product):string {
  $most=self::data()['cover_name']['max'];if(mb_strlen($product)<=$most){return $product;}$words=explode(' ',$product);
  for($n=count($words)-1;$n>0;$n--){$x=implode(' ',array_slice($words,0,$n));if(mb_strlen($x)<=$most&&preg_match('~(?:^| )(?:and|or|of|the|for)$~iu',$x)!==1){return $x;}}return $words[0];
 }
 /** The product the table of releases is about, when it is another one than the KEV entry names ("Google Chrome" for a flaw in "Chromium V8"), or null. */
 private static function otherProduct(stdClass $snap,array $parts):?string {
  if(count($parts)!==1||preg_match('~'.self::data()['fix_table']['other_product'].'~u',$parts[0])!==1){return null;}$t=$snap->scope->target;$words=static fn(string $x)=>explode(' ',CDCA_C2_Identity_Policy::norm($x));
  return array_intersect($words($parts[0]),array_merge($words($t->product),$words($snap->story_support->product),$words($t->vendor)))?null:$t->vendor.' '.$parts[0];
 }
 /** [components, step] when every line of the vendor's record names a part of the product ("SAP NetWeaver Enterprise Portal"), or null. */
 private static function onlyPart(string $name,array $steps):?array {
  $units=array_values(array_filter($steps,static fn($u)=>$u->kind==='record'));$parts=[];foreach($units as $u){preg_match_all('~^([^:\n]{3,120}): (?:affected|not affected)\b~um',$u->text,$m);$parts=array_merge($parts,$m[1]);}$parts=array_values(array_unique($parts));$fold=static fn($x)=>CDCA_C2_Identity_Policy::norm($x);$head=$fold($name).' ';
  if(!$parts||count($parts)>3||array_filter($parts,static fn($x)=>!str_starts_with($fold($x),$head)||preg_match('/[0-9]/',mb_substr($x,mb_strlen($name)))===1)){return null;}return [$parts,$units[0]];
 }
 /** [release, step]: the release the vendor's record names as the last affected one and the vendor's advice as the fix, or null. */
 private static function disagree(array $steps):?array {
  $fixes=implode("\n",array_map(static fn($u)=>$u->text,array_filter($steps,static fn($u)=>$u->kind==='fix')));
  foreach($steps as $u){if($u->kind!=='record'){continue;}preg_match_all('~: affected (?:[^\n]* )?through ([0-9]+(?:\.[0-9]+)+)\.$~um',$u->text,$m);foreach($m[1] as $v){if(preg_match('~(?<![\w.-])'.preg_quote($v,'~').'(?![\w-]|\.[0-9])~u',$fixes)===1){return [$v,$u];}}}return null;
 }
 public static function upcoming(string $text):bool {return self::hit(self::data()['upcoming']['pattern'],$text);}
 /** The sentence of CISA that says the software is part of other products, or null. */
 public static function spread(stdClass $f):?string {$v=self::data()['spread'];foreach(self::parts($f->text) as $x){if(self::hit($v[str_contains($f->locator,'notes')?'note':'pattern'],$x)&&!str_contains($x,'://')){return str_replace('"','',trim(preg_replace('/\s+/u',' ',$x)));}}return null;}
 public static function fixedBuilds(string $text):string {
  $out=[];foreach(explode("\n",$text) as $l){if(preg_match('~'.self::data()['steps']['build'].'~u',trim($l),$m)===1){$out[]=$m[1].(isset($m[3])&&$m[3]!==''?' ('.(stripos($m[2],'hotpatch')!==false?'hotpatch ':'').'KB'.$m[3].')':'');}}return implode(', ',array_values(array_unique($out)));
 }
 /** "one day", "14 days", "about 19 months", "more than three years". */
 private static function span(int $days):string {$w=self::data()['chronology']['numbers'];$word=static fn(int $n)=>$w[$n]??(string)$n;if($days<=60){return $word($days).($days===1?' day':' days');}return $days<730?'about '.$word(intdiv($days*100+1522,3044)).' months':'more than '.$word(intdiv($days,365)).' years';}
 /** [source, fragment, wordings, values]: the vendor's CVE record against the CISA listing of the same CVE. */
 private static function chronology(stdClass $snap):?array {
  $v=self::data()['chronology'];foreach($snap->sources as $src){$c=$src->cna_record??null;$day=$c->date_published??null;if(!$day||strcmp($day,substr($snap->created_at,0,10))>0){continue;}
   foreach($snap->sources as $kev){if($kev->role!=='cisa_kev'){continue;}$f=null;$mine=false;foreach($kev->fragments as $x){$mine=$mine||in_array($c->cve,CDCA_C2_Scope::cves($x->text),true);if($f===null&&str_contains($x->locator,self::data()['kev_date_locator'])){$f=$x;}}
    if(!$mine||$f===null||self::dueDate($f->text)===null){continue;}$n=(int)round((strtotime(trim($f->text).' UTC')-strtotime($day.' UTC'))/86400);
    return [$src->id,$src->fragments[0]->id,$v[$n===0?'same':($n>0?'before':'after')],['cve'=>$c->cve,'published'=>self::dueDate($day),'n'=>self::span(abs($n))]];}}return null;
 }
 /** "Portal and DXP", "NG/MF": two products under one name, and a workplace runs one of them: "Liferay DXP", "DXP". */
 private static function oneOf(stdClass $snap):array {
  $parts=array_map('trim',preg_split('~ and |/~u',$snap->story_support->product));if(count($parts)===1&&str_ends_with($parts[0],' core')){return [substr($parts[0],0,-5)];}if(count($parts)<2){return [];}$out=[];
  foreach($parts as $x){if($x===''){continue;}if(mb_strlen($x)>2){$out[]=$x;}$out[]=$snap->scope->target->vendor.' '.$x;}return $out;
 }
 /** PASS or why this is no scene of this flaw. Names and digits are checked by the document rules. */
 public static function scene(string $text,stdClass $snap):string {
  $v=self::data()['scene'];$parts=array_values(array_filter(preg_split('/(?<=[.!?])\s+/u',trim($text)),static fn($x)=>trim($x)!==''));$words=count(CDCA_C2_Story::words($text));
  if(preg_match('~'.$v['opening'].'~u',$text)!==1){return 'SCENARIO_TEXT_UNSUPPORTED';}if(count($parts)<$v['sentences'][0]||count($parts)>$v['sentences'][1]||$words<$v['words'][0]||$words>$v['words'][1]){return 'SCENARIO_LENGTH';}if(self::hit($v['denied'],$text)){return 'SCENARIO_TEXT_UNSUPPORTED';}
  $names=[$snap->story_support->product];$rows=$snap->article_support->affected_rows;if(self::otherProduct($snap,array_values(array_unique(array_map(static fn($r)=>$r->component,$rows))))!==null){$names[]=$rows[0]->component;}
  if(!array_filter($names,static fn($n)=>preg_match('~(?<!\w)'.preg_quote($n,'~').'(?!\w)~iu',$text)===1)&&!array_filter(self::oneOf($snap),static fn($n)=>preg_match('~(?<!\w)'.preg_quote($n,'~').'(?!\w)~u',$text)===1)){return 'SCENE_GENERIC';}
  return self::explained($text,$snap,'SCENARIO_TEXT_UNSUPPORTED',true);
 }
 /** PASS when every sentence about the attacker or the flaw stands in an official source; for the scene and for the explanation of the attack. The workplace a scene has introduced before ("your clinic") is no claim: its words are left out. */
 public static function explained(string $text,stdClass $snap,string $code='EXPLAINER_FACT',bool $scene=false):string {
  $v=self::data()['scene'];$same=self::data()['same_words']['map'];$split=static fn(string $re,string $t)=>array_values(array_filter(preg_split($re,trim($t)),static fn($x)=>trim($x)!==''));$parts=$split('/(?<=[.!?])\s+/u',$text);
  $stop=array_fill_keys(array_merge(CDCA_C2_Story::data('story-policy')['stop_words'],$v['everyday'],self::data()['same_words']['grammar']),true);$bag=static function(string $t)use($same,$stop):array {$out=[];foreach(CDCA_C2_Story::words($t) as $w){$w=preg_replace("/['’]s$/u",'',CDCA_C2_Story::norm($w));if(!isset($stop[$w])&&preg_match("/n['’]t$/u",$w)!==1){$out[$same[$w]??$w]=true;}}return $out;};$m0=$v['negation'];$free=false;
  $sayings=[];$known=[];$passages=[];foreach($snap->sources as $src){if($src->role==='cyberdat_context'||$src->content_truncated!==false){continue;}foreach($src->fragments as $f){if($f->kind==='cve_metadata'||($src->role==='cisa_kev'&&!str_contains($f->locator,self::data()['kev_description_locator']))){continue;}$passages[]=$f->text;foreach($split('/(?<=[.!?])\s+|\n/u',preg_replace('/(?<=[a-z])-(?=[a-z])/u',' ',$f->text)) as $y)foreach(array_unique(array_merge([$y],preg_split('~'.self::data()['same_words']['clause'].'~u',$y))) as $x){if(trim($x)===''){continue;}$b=$bag($x);$sayings[]=[$b,self::hit($m0['strict'],preg_replace('~'.$m0['access'].'~iu',' ',$x)),self::hit($m0['soft'],$x)];$free=$free||self::hit($m0['open'],$x);$known+=$b;}}}
  $w0=self::data()['conditions'];foreach($w0['source']['AV'] as $k=>$say){$seen=false;foreach($snap->sources as $src){if($src->content_truncated!==false){continue;}foreach($src->fragments as $f){$seen=$seen||(str_contains($f->locator,$w0['locator'])&&str_contains($f->text,$say));}}if($seen){$b=$bag('attacker '.str_replace('{name}','system',$w0['line']['AV'][$k]));$sayings[]=[$b,false,false];$known+=$b;}}
  $t=$snap->scope->target;$product=$snap->story_support->product;$names=$bag($t->vendor.' '.$t->product.' '.$product)+['system'=>true,'software'=>true];
  $place=[];$about=false;foreach($parts as $x){$x=self::withoutGloss($x);if($scene){$x=preg_replace('~'.$v['purpose'].'~iu',' ',$x);}$about=$about||self::hit($v['somebody'],$x);if(!self::hit($v['claim'],$x)||($scene&&!$about)){if($scene){$place+=array_diff_key($bag($x),$known);}continue;}if($free){$x=preg_replace('~'.$m0['access'].'~iu',' ',$x);}if(self::hedgeDropped($x,$passages,$t->vendor.' '.$t->product.' '.$product)!==null){return 'HEDGE_DROPPED';}$mine=array_diff_key($bag($x),$names,$place);$neg=self::hit($m0['strict'],$x);foreach(array_slice(preg_split('~'.$v['tail'].'~iu',$x),1) as $y){$z=array_diff_key($bag($y),$names,$place);if($z&&count(array_intersect_key($z,$known))*2<count($z)){return $code;}}if(!$mine){continue;}$ok=count(array_intersect_key($mine,$known))*2>=count($mine);$one=false;foreach($sayings as [$b,$n,$soft]){$one=$one||(($n===$neg||($neg&&$soft))&&count(array_intersect_key($mine,$b))>=min(2,count($mine)));}if(!$ok||!$one){return $code;}}
  return 'PASS';
 }
 /** Every frozen step is a literal passage of a complete text of the vendor. */
 public static function stepSupport(stdClass $s):void {
  $sources=[];foreach($s->sources as $x){$sources[$x->id]=$x;}foreach($s->article_support->step_support??[] as $u){$src=$sources[$u->source_id]??null;CDCA_C2_Error::need($src!==null&&$src->role==='vendor_advisory'&&$src->content_truncated===false,'ATTRIBUTION_ROLE');
   CDCA_C2_Error::need(($u->kind==='builds'?mb_strlen($u->text)<=self::data()['steps']['max_length']&&self::fixedBuilds($u->text)!=='':self::stepAllowed($u->text))&&count($u->fragment_ids)===1&&(bool)array_filter($src->fragments,static fn($f)=>$f->id===$u->fragment_ids[0]&&(in_array($u->kind,self::data()['steps']['by_line'],true)&&str_contains($u->text,"\n")?!array_diff(explode("\n",$u->text),explode("\n",$f->text)):str_contains($f->text,$u->text))),'FACT_NOT_IN_EVIDENCE');}
  CDCA_C2_Error::need(!self::lostStep($s),'VENDOR_STEP_LOST');
 }
 public static function stepAllowed(string $text):bool {return mb_strlen($text)<=self::data()['steps']['max_length']&&preg_match('~\{\{|\}\}|https?://~',self::stepText($text))!==1;}
 /** A vendor text has a passage under "Workaround" and no frozen step comes from it. */
 public static function lostStep(stdClass $s):bool {
  $v=self::data()['steps'];$has=(bool)array_filter($s->article_support->step_support??[],static fn($u)=>in_array($u->kind,['workaround','no_workaround','mitigation','fix','advice'],true));if($has){return false;}
  foreach($s->sources as $src){if($src->role!=='vendor_advisory'||$src->content_truncated!==false){continue;}foreach($src->fragments as $f){if($f->kind==='cve_metadata'||str_contains($f->locator,'#subject=')||str_contains($f->locator,'#template=')){continue;}
   $lines=array_values(array_filter(array_map('trim',explode("\n",$f->text)),static fn($x)=>$x!==''));$own=str_contains($f->locator,'/workarounds/');$at=null;foreach($lines as $i=>$x){if(self::hit($v['heading'],$x)){$at=$i;break;}}if($at===null&&!$own){continue;}
   $first=$lines[($at??0)+($own?0:1)]??null;if($first!==null&&(count(CDCA_C2_Story::words($first))>=5||self::hit($v['none'],$first))){return true;}}}return false;
 }
 private static function wordsOf(string $text,array $ignore=[]):array {static $stop=null;$stop??=array_fill_keys(CDCA_C2_Story::data('story-policy')['stop_words'],true);$same=self::data()['same_words']['map'];$out=[];foreach(CDCA_C2_Story::words($text) as $w){$w=CDCA_C2_Story::norm($w);$k=$same[$w]??$w;if(!isset($stop[$w])&&!isset($stop[$k])&&!isset($ignore[$w])&&!isset($ignore[$k])){$out[$k]=true;}}return $out;}
 /** The first sentence that tells as certain what its source only calls possible ("lets attackers run code" for "potentially execute code"), or null. */
 public static function hedgeDropped(string $text,array $passages,string $names,int $least=2):?string {
  $v=self::data()['hedge'];$ignore=array_fill_keys($v['ignore'],true)+self::wordsOf($names);$bag=static fn(string $t)=>self::wordsOf(preg_replace('~'.$v['word'].'~iu',' ',$t),$ignore);$said=[];foreach($passages as $t){foreach(self::parts($t) as $y){$said[$y]=true;}}
  foreach(self::parts(self::bare($text)) as $x){$mine=$bag($x);if(self::hit($v['word'],$x)||!$mine||!self::hit($v['about'],$x)){continue;}$free=$bound=0;$both=static fn(string $t)=>array_intersect_key($mine,$bag($t));
   foreach(array_keys($said) as $s){$s=(string)$s;if(preg_match('~'.$v['word'].'~iu',$s,$m,PREG_OFFSET_CAPTURE)!==1){$free=max($free,count($both($s)));continue;}
    preg_match_all('~(?:'.$v['narrow'].')([^,;.]*)~iu',$s,$k);$narrow=array_map(static fn($t)=>count($both($t)),$k[1]);$before=$both(substr($s,0,$m[0][1]));$after=$both(substr($s,$m[0][1]+strlen($m[0][0])));
    if($narrow&&max($narrow)>=$least){$bound=max($bound,max($narrow));}elseif(count($after)>count($before)){$bound=max($bound,count($after));}else{$free=max($free,count($before+$after));}}
   if($bound>=$least&&$bound>$free){return $x;}}return null;
 }
 /** Names of variables, functions and flags the official texts use; the names of the target are words. */
 private static function names(stdClass $snap):array {$t=$snap->scope->target;$n=array_values(array_unique(array_merge([$t->vendor,$t->product],$snap->story_support->entity_names)));usort($n,static fn($a,$b)=>[mb_strlen($b),$a]<=>[mb_strlen($a),$b]);return $n;}
 private static function codeNames(stdClass $snap):array {
  $v=self::data()['code_names'];$out=array_fill_keys($v['jargon'],true);
  foreach($snap->sources as $src){if(!in_array($src->role,['vendor_advisory','nvd','cisa_kev'],true)){continue;}foreach($src->fragments as $f){if($f->kind==='cve_metadata'||str_contains($f->locator,'#template=')){continue;}foreach($v['sources'] as $p){preg_match_all('~'.$p.'~u',$f->text,$m);foreach($m[1] as $w){$out[CDCA_C2_Story::norm($w)]=true;}}}}
  foreach($v['plain'] as $w){unset($out[$w]);}foreach(self::names($snap) as $n){preg_match_all('/\w+/u',$n,$m);foreach($m[0] as $w){unset($out[CDCA_C2_Story::norm($w)]);}}return $out;
 }
 public static function codeName(string $text,stdClass $snap):?string {
  $plain=preg_replace('/\{\{[a-z_]+\}\}/',' ',self::bare($text));foreach(self::names($snap) as $n){$plain=preg_replace('~(?<!\w)'.preg_quote($n,'~').'(?!\w)~iu',' ',$plain);}$v=self::data()['code_names'];$parts=[];foreach($snap->sources as $src){foreach($src->fragments as $f){preg_match_all('~'.$v['parts'].'~u',$f->text,$m);foreach(array_slice($m,1) as $g){foreach($g as $w){if($w!==''){$parts[CDCA_C2_Story::norm($w)]=true;}}}}}
  preg_match_all('~'.$v['shape'].'~u',$plain,$m);foreach($m[0] as $x){if(!isset($parts[CDCA_C2_Story::norm($x)])){return $x;}}
  $known=array_diff_key(self::codeNames($snap),$parts);preg_match_all('/\w+/u',$plain,$m);foreach($m[0] as $w){if(isset($known[CDCA_C2_Story::norm($w)])){return $w;}}return null;
 }
 /** PASS, NOTICE (a sentence built from frozen facts) or a refusal code. */
 public static function text(string $field,string $kind,string $text,array $attrs,array $numbers,array $sources,stdClass $snap):string {
  $plain=self::bare($text);
  foreach(self::codeLines($snap) as $l){if(!str_starts_with($field,'/'.$l['section'].'/')||!in_array($plain,$l['options'],true)){continue;}$a=count($attrs)===1?$attrs[0]:null;$n=$a?($numbers[$a->marker]??null):null;preg_match_all('/\[([1-9][0-9]?)\]/',$text,$m);
   return $kind==='fact'&&$a&&$a->claim===$l['claim']&&$a->source_id===$l['source_id']&&!array_diff($l['fragment_ids'],$a->fragment_ids)&&$n&&$n->source_id===$a->source_id&&!array_diff($a->fragment_ids,$n->fragment_ids)&&$m[1]===[(string)$a->marker]?'NOTICE':'ATTRIBUTION_ROLE';}
  if(self::codeName($text,$snap)!==null){return 'CODE_NAME_IN_PROSE';}
  if(!preg_match('~^/(?:what_to_do|unknowns|cover)/~',$field)&&self::hit(self::data()['advice']['pattern'],$plain)){return 'ADVICE_MISPLACED';}
  $cited=[];foreach($attrs as $a){foreach($sources[$a->source_id]->fragments??[] as $f){if(in_array($f->id,$a->fragment_ids,true)){$cited[]=$f->text;}}}$t=$snap->scope->target;$head=in_array($field,['/hook','/cover_line'],true);
  if($kind==='fact'&&self::hedgeDropped($text,$cited,$t->vendor.' '.$t->product.' '.$snap->story_support->product,$head?1:2)!==null){return 'HEDGE_DROPPED';}
  if($head){/* A headline ("flaw lets attackers in") is certain only when an effect of the source is. */$effects=[];foreach($cited as $x){foreach(self::parts($x) as $y){if(self::hit(self::data()['hedge']['effect'],$y)){$effects[]=$y;}}}if($effects&&!self::hit(self::data()['hedge']['word'],$plain)&&!array_filter($effects,static fn($y)=>!self::hit(self::data()['hedge']['word'],$y))){return 'HEDGE_DROPPED';}}
  $h=self::data()['headline'];if(in_array($field,['/hook','/cover_line'],true)&&self::hit($h['denied'],$text)){return 'STYLE_HEADLINE';}if($field==='/hook'&&!(self::hit($h['actor'],$text)&&self::hit($h['can'],$text))){return 'STYLE_HEADLINE';}
  if(self::statementMismatch($text,(string)$snap->scope->target->vendor,self::statementActors($snap))!==null){return 'ATTRIBUTION_ROLE';}
  return $kind==='fact'&&self::directiveDistorted($text,$attrs,$sources)?'ATTRIBUTION_ROLE':'PASS';
 }
 /** PASS when the first word and at least half of the words of a title stand in its card or in an official text, and it is as careful as the card. */
 public static function cardTitle(string $title,string $text,stdClass $snap):string {
  $t=$snap->scope->target;$names=$t->vendor.' '.$t->product.' '.$snap->story_support->product;$free=self::wordsOf($names)+array_fill_keys(self::data()['cards']['neutral'],true);$mine=self::wordsOf($title,$free);$pool=self::wordsOf($text);
  foreach($snap->sources as $src){if($src->role==='cyberdat_context'||$src->content_truncated!==false){continue;}foreach($src->fragments as $f){if($f->kind!=='cve_metadata'){$pool+=self::wordsOf($f->text);}}}
  if(count(array_intersect_key($mine,$pool))*2<count($mine)||array_diff_key(self::wordsOf(CDCA_C2_Story::words($title)[0]??'',$free),$pool)){return 'EXPLAINER_FACT';}
  return !self::hit(self::data()['cards']['hedge'],$title)&&self::hedgeDropped('An attacker '.$title.'.',[$text],$names,1)!==null?'HEDGE_DROPPED':'PASS';
 }
 /** The cards stand first, three or four of them, or there is none; their sentences pass the checks of the section, the titles cardTitle(). */
 public static function cards(stdClass $doc,stdClass $snap):void {
  $items=$doc->how_attack_works;$cards=array_values(array_filter($items,static fn($p)=>property_exists($p,'title')));if(!$cards){return;}[$low,$high]=self::data()['cards']['steps'];$n=count($cards);
  if($n<$low||$n>$high||$cards!==array_slice($items,0,$n)||array_filter($cards,static fn($p)=>$p->kind!=='explainer')||property_exists($doc,'attack_result')){throw new CDCA_C2_Error('INVALID_SCHEMA','/how_attack_works');}
  foreach($cards as $i=>$p){$code=self::cardTitle($p->title,$p->text,$snap);if($code!=='PASS'){throw new CDCA_C2_Error($code,'/how_attack_works/'.$i.'/title');}}
 }
 /** What the frozen facts tell the reader to do is in the story: the code of the first gap, or null. */
 public static function gap(stdClass $doc,stdClass $snap):?string {
  foreach(self::codeLines($snap) as $l){if(str_starts_with($l['key'],'context_')){continue;}$told=false;foreach($doc->{$l['section']} as $p){$told=$told||in_array(self::bare($p->text),$l['options'],true);}if(!$told){return $l['key']==='fix'?'FIX_VERSIONS_MISSING':'ACTION_STEP_MISSING';}}return null;
 }
 /** The "not" inside the name of a weakness ("not failing securely") is no denial. */
 public static function withoutNames(string $t):string {foreach(self::$active===null?[]:self::$active['same_words']['names_with_not'] as $n){$t=str_replace($n,substr($n,4),$t);}return $t;}
 /** The text without the asides that explain a word ("a buffer (a reserved piece of memory)"); one that speaks of the attacker, the flaw or an effect stays. */
 public static function withoutGloss(string $t):string {if(self::$active===null){return $t;}$d=self::$active;return preg_replace_callback('~'.$d['same_words']['gloss'].'~u',static fn($m)=>self::hit($d['same_words']['gloss_claim'],$m[0])?$m[0]:' ',$t);}
 public static function sameWords():array {return self::$active===null?[]:self::$active['same_words']['map'];}
 /** Words that carry no fact (which, how, someone); null without the story rules. */
 public static function grammar():?array {return self::$active===null?null:self::$active['same_words']['grammar'];}
 /** "... without a password" is no claim of its own when an official text says that the attacker needs no account. */
 public static function withoutAccess(string $t,string $joined):string {if(self::$active===null){return $t;}$n=self::$active['scene']['negation'];return self::hit($n['open'],$joined)?preg_replace('~'.$n['access'].'~iu',' ',$t):$t;}
 public static function clauses(array $parts):array {if(self::$active===null){return $parts;}foreach($parts as $z){$parts=array_merge($parts,preg_split('~'.self::$active['same_words']['clause'].'~u',$z));}return $parts;}
 public static function wordCount(array $default,stdClass $doc):array {if(self::$active===null){return $default;}$d=self::$active['document'];return in_array($d['flag'],$doc->flags??[],true)?[$d['short_minimum'],$d['word_count'][0]-1]:$d['word_count'];}

 // ---- versions
 private static function releases(string $text):array {preg_match_all('/(?<![\w.])[vV]?((?:([0-9]+)(?:\.[0-9]+)+-(?!\2\.)[0-9]+(?:\.[0-9]+)?|[0-9]+(?:\.[0-9]+)+))(?![\w]|\.[0-9])(?!\s*(?i:HF|SP|hotfix|update|patch|fix\s?pack|service\s?pack)\s*[0-9])/u',$text,$m);return array_map(static fn($v)=>array_map('intval',preg_split('/[.-]/',$v)),$m[1]);}
 private static function compare(array $a,array $b):int {$n=max(count($a),count($b));return array_pad($a,$n,0)<=>array_pad($b,$n,0);}
 /** True when a fixed release lies inside the affected range of the same branch: such a row contradicts itself. */
 public static function fixInside(string $vulnerable,string $fixed):bool {
  $v=self::releases($vulnerable);if(!$v){return false;}$last=self::hit('\b(?:and|or)\s+(?:earlier|prior|older|below|lower)\b|\bthrough\b|\bthru\b|<=|\bup to and including\b',$vulnerable);$before=!$last&&self::hit('\b(?:before|prior to|earlier than|up to|below)\b|<',$vulnerable);
  $top=$v[0];foreach($v as $x){if(self::compare($x,$top)>0){$top=$x;}}$low=count($v)>1&&self::hit('\bthrough\b|\bthru\b|\bbefore\b|>|^\s*[0-9.]+\s*(?:-|–|to)\s*[0-9]',$vulnerable)&&self::compare($v[0],$top)<0?$v[0]:null;
  foreach(self::releases($fixed) as $f){if(array_slice($f,0,2)!==array_slice($top,0,2)){continue;}$c=self::compare($f,$top);$inside=$last?$c<=0:($before?$c<0:(bool)array_filter($v,static fn($x)=>count($f)===count($x)&&self::compare($f,$x)===0));if($inside&&($low===null||self::compare($f,$low)>=0)){return true;}}return false;
 }
 public static function vendorTexts(stdClass $s):array {$out=[];foreach($s->sources as $src){if($src->role==='vendor_advisory'&&$src->content_truncated===false){foreach($src->fragments as $f){if(!str_contains($f->locator,'#template=')){$out[]=$f->text;}}}}return $out;}
 /** The releases an official text names as fixed ("fixed in v10.4.18+security-01, v11.2.9+security-01"). */
 public static function toldFixed(array $texts):array {
  $v=self::data()['fixed_releases'];$out=[];foreach($texts as $t){preg_match_all('~'.$v['lead'].'~iu',$t,$leads,PREG_OFFSET_CAPTURE);foreach($leads[0] as [$lead,$at]){if(preg_match('~'.$v['list'].'~iu',substr($t,$at+strlen($lead)),$m)){$out[]=$m[0];}}}return $out;
 }
 public static function rowsContradict(array $rows,array $texts=[]):bool {foreach(self::toldFixed($texts) as $told){foreach($rows as $a){if(self::fixInside(((object)$a)->vulnerable,$told)){return true;}}}foreach($rows as $a){foreach($rows as $b){$a=(object)$a;$b=(object)$b;if($a->component===$b->component&&self::fixInside($a->vulnerable,$b->fixed)&&!($a!=$b&&self::linesApart($a,$b))){return true;}}}return false;}
 /** Both rows end at their own fixed release with a build number behind a dash: two build lines of one branch. */
 private static function linesApart(stdClass $a,stdClass $b):bool {foreach([$a,$b] as $x){if(!str_ends_with($x->vulnerable,'before '.$x->fixed)||preg_match('/[0-9]-[0-9]|[0-9] [A-Z]/',$x->fixed)!==1){return false;}}return true;}
 /** How often the story and the look at it may be repeated. */
 public static function repairs():int {return self::data()['repairs']['calls'];}
 public static function coverRepairs():int {return self::data()['cover_repair']['calls'];}

 /** An article that does not say how the attack works is no article. */
 public static function sections(stdClass $doc):void {foreach(self::data()['document']['required_sections'] as $section=>$code){if(!$doc->{$section}){throw new CDCA_C2_Error($code,'/'.$section);}}}
 /** What the sources leave open is said, not skipped. */
 public static function document(stdClass $doc,stdClass $s):void {
  if(!self::applies($s)){return;}self::stepSupport($s);if(in_array('ask',array_column(self::codeLines($s),'key'),true)){return;}foreach($s->story_support->omissions as $u){if(!in_array($u->fact_key,self::data()['required_unknowns'],true)){continue;}CDCA_C2_Error::need((bool)array_filter($doc->attributions,static fn($a)=>str_starts_with($a->field,'/unknowns/')&&($a->support_id??null)===$u->id),'SUPPORT_UNKNOWN');}
 }
}
