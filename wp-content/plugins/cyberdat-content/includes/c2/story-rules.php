<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
require_once __DIR__.'/identity-policy.php';
/** c2-story-derivation/3 (v2.5/story-rules.json): which passages prove a story, without a phrase list. Snapshots without the marker keep /1. */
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
/** Digits stay forbidden, except in a directive the cited CISA text names and in the exact name of the vendor or the product. */
 public static function mask(string $text,array $attrs,array $sources,stdClass $snap):string {
  $text=self::maskDirectives($text,$attrs,$sources);$t=$snap->scope->target;$names=array_values(array_unique(array_filter([$t->vendor.' '.$t->product,$t->product,$snap->story_support->product,$t->vendor],static fn($n)=>preg_match('/[0-9]/',$n)===1)));usort($names,static fn($a,$b)=>[mb_strlen($b),$a]<=>[mb_strlen($a),$b]);
  foreach($names as $n){foreach($snap->sources as $s){foreach($s->fragments as $f){if(str_contains($f->text,$n)){$text=preg_replace_callback('~(?<![\w-])'.preg_quote($n,'~').'(?![\w-])~u',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$text);continue 3;}}}}
  // The full name joins two frozen names ("Vercel Next.js"): it is what the target says, in every kind of text.
  return preg_replace_callback('~(?<!\w)'.preg_quote(self::fullName($snap),'~').'(?!\w)~u',static fn($m)=>str_repeat(' ',mb_strlen($m[0])),$text);
 }

 // ---- sentences built from frozen facts
 public static function bare(string $text):string {return trim(preg_replace('/\s*\[[1-9][0-9]?\]/u','',$text));}
 public static function fullName(stdClass $snap):string {
  $t=$snap->scope->target;$p=$snap->story_support->product;$fold=static fn($x)=>CDCA_C2_Identity_Policy::norm($x);$first=preg_split('/\s+/u',$fold($t->vendor))[0];return str_starts_with($fold($p),$first)?$p:$t->vendor.' '.$p;
 }
 /** A step as a reader sees it: without link targets and empty lines. */
 public static function stepText(string $text):string {
  $lines=array_map(static fn($l)=>trim(preg_replace('/\s+/u',' ',preg_replace('~'.self::data()['steps']['reference'].'~iu',' […]',preg_replace('/\s*\[\s*"[^"\]]*"\s*\]/u','',$l)))),explode("\n",$text));return implode("\n",array_filter($lines,static fn($l)=>$l!==''));
 }
 private static function listed(array $xs,string $last=' and '):string {$xs=array_values($xs);$end=array_pop($xs);return $xs?implode(', ',$xs).$last.$end:$end;}
 public static function dueDate(string $text):?string {return preg_match('/^([0-9]{4})-([0-9]{2})-([0-9]{2})$/D',trim($text),$m)===1&&(int)$m[2]>=1&&(int)$m[2]<=12?(int)$m[3].' '.self::data()['months'][(int)$m[2]-1].' '.$m[1]:null;}
 /** Every sentence the frozen facts give, in the order of the story: key, section, claim, source_id, fragment_ids, options. */
 public static function codeLines(stdClass $snap):array {
  $d=self::data();$l=$d['lines'];$t=$snap->scope->target;$art=$snap->article_support;$values=['vendor'=>$t->vendor,'name'=>self::fullName($snap),'cves'=>self::listed(($snap->bulletin_group->cves??[])?:[$t->cve])];$out=[];
  $fill=static fn(array $texts,array $more=[])=>array_map(static fn($x)=>preg_replace_callback('/\{([a-zA-Z0-9]+)\}/',static fn($m)=>($more+$values)[$m[1]],$x),$texts);
  $line=static function(string $key,string $section,string $claim,string $source,array $fragments,array $options)use(&$out){$out[]=['key'=>$key,'section'=>$section,'claim'=>$claim,'source_id'=>$source,'fragment_ids'=>$fragments,'options'=>$options];};
  $find=static function(stdClass $src,string $locator):?stdClass {foreach($src->fragments as $f){if(str_contains($f->locator,$locator)){return $f;}}return null;};$c=$d['conditions'];
  $kev=static function(stdClass $src):?string {foreach($src->fragments as $x){if(str_contains($x->locator,'cisa_original.cveID')&&($v=CDCA_C2_Scope::cves($x->text))){return $v[0];}}return null;};
  foreach($snap->sources as $src){$f=$src->role==='cisa_kev'?$find($src,$d['kev_ransomware_locator']):null;if($f!==null&&trim($f->text)==='Known'&&$kev($src)!==null){$line('ransomware','what_happened','exploitation',$src->id,[$f->id],$fill($l['ransomware'],['cve'=>$kev($src)]));break;}}
  $when=self::chronology($snap);if($when!==null){$line('chronology','what_happened','vulnerability_description',$when[0],[$when[1]],$fill($when[2],$when[3]));}
  foreach($snap->sources as $src){$f=isset($src->cna_record)?$find($src,$c['locator']):null;if($f===null){continue;}
   $k=[];foreach(['AV','PR','UI'] as $g){foreach($c['source'][$g] as $v=>$x){if(!isset($k[$g])&&str_contains($f->text,$x)){$k[$g]=$v;}}}if(count($k)!==3){continue;}
   $local=$k['AV']==='L'&&$k['UI']==='R';$way=$fill([$local?$c['local_user']:$c['line']['AV'][$k['AV']]])[0];
   $line('conditions','what_this_means','vulnerability_description',$src->id,[$f->id],$fill($l['conditions'],['AV'=>$way,'needs'=>$local?$c['local_needs'][$k['PR']]:$c['needs'][$k['PR'].$k['UI']]]));break;}
  $rows=$art->affected_rows;$steps=$art->step_support??[];
  if($rows){$fixed=[];$ids=[];foreach($rows as $r){$xs=explode(', ',$r->fixed);if(array_filter($xs,static fn($x)=>preg_match('/^[vV]?[0-9]+(?:\.[0-9]+)+$/D',$x)!==1)){$xs=[$r->fixed];}$fixed=array_merge($fixed,$xs);$ids=array_merge($ids,$r->fragment_ids);}$fixed=array_values(array_unique($fixed));
   $typed=!array_filter($fixed,static fn($x)=>preg_match('/[0-9]/',$x)!==1);$texts=count($fixed)===1&&$typed?$fill($l['fix_one'],['releases'=>$fixed[0]]):(count($fixed)<=4&&$typed?$fill($l['fix_many'],['releases'=>self::listed($fixed,' or ')]):$fill($l['fix_table']));
   if(count(array_unique(array_map(static fn($r)=>$r->source_id,$rows)))===1){$line('fix','what_to_do','fix',$rows[0]->source_id,array_values(array_unique($ids)),array_map(static fn($x)=>$x."\n{{affected_table}}",$texts));}}
  foreach($snap->sources as $src){$same=$src->cna_record->same_vulnerability??null;if($same){$line('also','what_to_do','fix',$src->id,[($find($src,'#template=cna-affected/1')??$src->fragments[0])->id],$fill($l['also'],['releases'=>self::listed($same->releases),'cve2'=>$same->cve]));}}
  foreach(['affected','record','fix','builds','workaround','no_workaround','advice','check'] as $kind){foreach($steps as $u){if($u->kind!==$kind){continue;}
   if($kind==='builds'){$line($u->id,'what_to_do','fix',$u->source_id,$u->fragment_ids,$fill($l['builds'],['builds'=>self::fixedBuilds($u->text)]));}
   elseif($kind==='fix'&&self::hit($d['steps']['boilerplate'],$u->text)){$line($u->id,'what_to_do','fix',$u->source_id,$u->fragment_ids,$fill($l['released']));}
   else{$none=$kind==='no_workaround';$line($u->id,in_array($kind,['affected','record'],true)?'what_this_means':'what_to_do',$none?'workaround':$d['steps']['claims'][$kind],$u->source_id,$u->fragment_ids,$none?$fill($l['no_workaround']):$fill($l[$kind],['text'=>self::stepText($u->text)]));}}}
  foreach($snap->sources as $src){if($src->role!=='cyberdat_context'){continue;}foreach(['check_version','check_exposure','after_patching'] as $name){foreach($src->fragments as $f){if(($src->context_provenance->field_map->{$f->id}??null)===$name){$line('context_'.$name,'what_to_do','how_to_check',$src->id,[$f->id],$fill($l['context'][$name],['text'=>$f->text]));break;}}}}
  foreach($snap->sources as $src){if($src->role!=='cisa_kev'){continue;}$f=$find($src,$d['kev_due_locator']);$due=$f?self::dueDate($f->text):null;$cve=$kev($src);
   if($due!==null&&$cve!==null){$line('cisa','what_to_do','fix',$src->id,[$f->id],$fill($l[strcmp(trim($f->text),substr($snap->created_at,0,10))<0?'cisa_past':'cisa'],['due'=>$due,'cve'=>$cve]));break;}}
  return $out;
 }
 public static function fixedBuilds(string $text):string {
  $out=[];foreach(explode("\n",$text) as $l){if(preg_match('~'.self::data()['steps']['build'].'~u',trim($l),$m)===1){$out[]=$m[1].(isset($m[2])&&$m[2]!==''?' (KB'.$m[2].')':'');}}return implode(', ',array_values(array_unique($out)));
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
 /** PASS or why this is no scene of this flaw. Names and digits are checked by the document rules. */
 public static function scene(string $text,stdClass $snap):string {
  $v=self::data()['scene'];$same=self::data()['same_words']['map'];$split=static fn(string $re,string $t)=>array_values(array_filter(preg_split($re,trim($t)),static fn($x)=>trim($x)!==''));$parts=$split('/(?<=[.!?])\s+/u',$text);$words=count(CDCA_C2_Story::words($text));
  if(preg_match('~'.$v['opening'].'~u',$text)!==1){return 'SCENARIO_TEXT_UNSUPPORTED';}if(count($parts)<$v['sentences'][0]||count($parts)>$v['sentences'][1]||$words<$v['words'][0]||$words>$v['words'][1]){return 'SCENARIO_LENGTH';}if(self::hit($v['denied'],$text)){return 'SCENARIO_TEXT_UNSUPPORTED';}
  $stop=array_fill_keys(array_merge(CDCA_C2_Story::data('story-policy')['stop_words'],$v['everyday']),true);$bag=static function(string $t)use($same,$stop):array {$out=[];foreach(CDCA_C2_Story::words($t) as $w){$w=CDCA_C2_Story::norm($w);if(!isset($stop[$w])){$out[$same[$w]??$w]=true;}}return $out;};$no='\b(?:not|never|no|neither|without)\b';
  $sayings=[];$known=[];foreach($snap->sources as $src){if($src->role==='cyberdat_context'||$src->content_truncated!==false){continue;}foreach($src->fragments as $f){if($f->kind==='cve_metadata'||($src->role==='cisa_kev'&&!str_contains($f->locator,self::data()['kev_description_locator']))){continue;}foreach($split('/(?<=[.!?])\s+|\n/u',$f->text) as $x){$b=$bag($x);$sayings[]=[$b,self::hit($no,$x)];$known+=$b;}}}
  $t=$snap->scope->target;$product=$snap->story_support->product;$names=$bag($t->vendor.' '.$t->product.' '.$product);$generic=[];foreach($v['generic'] as $w){$generic[$same[$w]??$w]=true;}
  $special=array_diff_key($known,$names,$generic);$least=0;foreach($v['specific']['steps'] as [$size,$n]){if(count($special)>=$size){$least=$n;break;}}
  if(preg_match('~(?<!\w)'.preg_quote($product,'~').'(?!\w)~iu',$text)!==1||count(array_intersect_key($bag($text),$special))<$least){return 'SCENE_GENERIC';}
  foreach($parts as $x){if(!self::hit($v['claim'],$x)){continue;}$mine=array_diff_key($bag($x),$names);$neg=self::hit($no,$x);if(!$mine){continue;}$ok=count(array_intersect_key($mine,$known))*2>=count($mine);$one=false;foreach($sayings as [$b,$n]){$one=$one||($n===$neg&&count(array_intersect_key($mine,$b))>=min(2,count($mine)));}if(!$ok||!$one){return 'SCENARIO_TEXT_UNSUPPORTED';}}
  return 'PASS';
 }
 /** Every frozen step is a literal passage of a complete text of the vendor. */
 public static function stepSupport(stdClass $s):void {
  $sources=[];foreach($s->sources as $x){$sources[$x->id]=$x;}foreach($s->article_support->step_support??[] as $u){$src=$sources[$u->source_id]??null;CDCA_C2_Error::need($src!==null&&$src->role==='vendor_advisory'&&$src->content_truncated===false,'ATTRIBUTION_ROLE');
   CDCA_C2_Error::need(($u->kind==='builds'?mb_strlen($u->text)<=self::data()['steps']['max_length']&&self::fixedBuilds($u->text)!=='':self::stepAllowed($u->text))&&count($u->fragment_ids)===1&&(bool)array_filter($src->fragments,static fn($f)=>$f->id===$u->fragment_ids[0]&&str_contains($f->text,$u->text)),'FACT_NOT_IN_EVIDENCE');}
 }
 public static function stepAllowed(string $text):bool {return mb_strlen($text)<=self::data()['steps']['max_length']&&preg_match('~\[[1-9][0-9]?\]|\{\{|https?://~',self::stepText($text))!==1;}
 /** PASS, NOTICE (a sentence built from frozen facts) or a refusal code. */
 public static function text(string $field,string $kind,string $text,array $attrs,array $numbers,array $sources,stdClass $snap):string {
  $plain=self::bare($text);
  foreach(self::codeLines($snap) as $l){if(!str_starts_with($field,'/'.$l['section'].'/')||!in_array($plain,$l['options'],true)){continue;}$a=count($attrs)===1?$attrs[0]:null;$n=$a?($numbers[$a->marker]??null):null;preg_match_all('/\[([1-9][0-9]?)\]/',$text,$m);
   return $kind==='fact'&&$a&&$a->claim===$l['claim']&&$a->source_id===$l['source_id']&&!array_diff($l['fragment_ids'],$a->fragment_ids)&&$n&&$n->source_id===$a->source_id&&!array_diff($a->fragment_ids,$n->fragment_ids)&&$m[1]===[(string)$a->marker]?'NOTICE':'ATTRIBUTION_ROLE';}
  $h=self::data()['headline'];if(in_array($field,['/hook','/cover_line'],true)&&self::hit($h['denied'],$text)){return 'STYLE_HEADLINE';}if($field==='/hook'&&!(self::hit($h['actor'],$text)&&self::hit($h['can'],$text))){return 'STYLE_HEADLINE';}
  if(self::statementMismatch($text,(string)$snap->scope->target->vendor,self::statementActors($snap))!==null){return 'ATTRIBUTION_ROLE';}
  return $kind==='fact'&&self::directiveDistorted($text,$attrs,$sources)?'ATTRIBUTION_ROLE':'PASS';
 }
 /** What the frozen facts tell the reader to do is in the story: the code of the first gap, or null. */
 public static function gap(stdClass $doc,stdClass $snap):?string {
  foreach(self::codeLines($snap) as $l){if(str_starts_with($l['key'],'context_')){continue;}$told=false;foreach($doc->{$l['section']} as $p){$told=$told||in_array(self::bare($p->text),$l['options'],true);}if(!$told){return $l['key']==='fix'?'FIX_VERSIONS_MISSING':'ACTION_STEP_MISSING';}}return null;
 }
 /** The "not" inside the name of a weakness ("not failing securely") is no denial. */
 public static function withoutNames(string $t):string {foreach(self::$active===null?[]:self::$active['same_words']['names_with_not'] as $n){$t=str_replace($n,substr($n,4),$t);}return $t;}
 public static function sameWords():array {return self::$active===null?[]:self::$active['same_words']['map'];}
 public static function wordCount(array $default,stdClass $doc):array {if(self::$active===null){return $default;}$d=self::$active['document'];return in_array($d['flag'],$doc->flags??[],true)?[$d['short_minimum'],$d['word_count'][0]-1]:$d['word_count'];}

 // ---- versions
 private static function releases(string $text):array {preg_match_all('/(?<![\w.])[vV]?([0-9]+(?:\.[0-9]+)+)(?![\w]|\.[0-9])(?!\s*(?i:HF|SP|hotfix|update|patch|fix\s?pack|service\s?pack)\s*[0-9])/u',$text,$m);return array_map(static fn($v)=>array_map('intval',explode('.',$v)),$m[1]);}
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
 public static function rowsContradict(array $rows,array $texts=[]):bool {foreach(self::toldFixed($texts) as $told){foreach($rows as $a){if(self::fixInside(((object)$a)->vulnerable,$told)){return true;}}}foreach($rows as $a){foreach($rows as $b){$a=(object)$a;$b=(object)$b;if($a->component===$b->component&&self::fixInside($a->vulnerable,$b->fixed)){return true;}}}return false;}
 public static function coverRepairs():int {return self::data()['cover_repair']['calls'];}

 /** What the sources leave open is said, not skipped. */
 public static function document(stdClass $doc,stdClass $s):void {
  if(!self::applies($s)){return;}self::stepSupport($s);foreach($s->story_support->omissions as $u){if(!in_array($u->fact_key,self::data()['required_unknowns'],true)){continue;}CDCA_C2_Error::need((bool)array_filter($doc->attributions,static fn($a)=>str_starts_with($a->field,'/unknowns/')&&($a->support_id??null)===$u->id),'SUPPORT_UNKNOWN');}
 }
}
