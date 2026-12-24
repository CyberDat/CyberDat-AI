<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
/** c2-story-derivation/2 (v2.5/story-rules.json): which passages prove a story, without a phrase list. Snapshots without the marker keep /1. */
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
 public static function fixOrigins(stdClass $s):array {
  $u=$s->article_support->fix_statement??null;if($u===null){return [];}$src=null;foreach($s->sources as $x){if($x->id===$u->source_id){$src=$x;}}CDCA_C2_Error::need($src!==null&&$src->role==='vendor_advisory'&&$src->content_truncated===false,'ATTRIBUTION_ROLE');
  CDCA_C2_Error::need(!self::fixWithdrawn(self::vendorTexts($s)),'FACT_NOT_IN_EVIDENCE');$ids=array_map(static fn($f)=>$f->id,$src->fragments);CDCA_C2_Error::need((bool)array_filter($src->fragments,static fn($f)=>in_array($f->id,$u->fragment_ids,true)&&self::fixStatement($f->text)!==null)&&!array_diff($u->fragment_ids,$ids),'FACT_NOT_IN_EVIDENCE');return [['source_id'=>$u->source_id,'fragment_ids'=>$u->fragment_ids]];
 }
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
 private static function bare(string $text):string {return trim(preg_replace('/\s*\[[1-9][0-9]?\]/u','',$text));}
 public static function fixNotice(stdClass $snap):string {return str_replace('{vendor}',$snap->scope->target->vendor,self::data()['fix_statement']['text']);}
 /** PASS, NOTICE (the one fixed sentence about a fix without a release number) or a refusal code. */
 public static function text(string $field,string $kind,string $text,array $attrs,array $numbers,array $sources,stdClass $snap):string {
  $origins=$snap->story_support->fix_origins??[];
  if(str_starts_with($field,'/what_to_do/')&&$origins&&self::bare($text)===self::fixNotice($snap)){$a=count($attrs)===1?$attrs[0]:null;$o=$origins[0];$n=$a?($numbers[$a->marker]??null):null;preg_match_all('/\[([1-9][0-9]?)\]/',$text,$m);
   return $a&&$a->claim==='fix'&&$a->source_id===$o->source_id&&!array_diff($o->fragment_ids,$a->fragment_ids)&&$n&&$n->source_id===$a->source_id&&!array_diff($a->fragment_ids,$n->fragment_ids)&&$m[1]===[(string)$a->marker]?'NOTICE':'ATTRIBUTION_ROLE';}
  if(self::statementMismatch($text,(string)$snap->scope->target->vendor,self::statementActors($snap))!==null){return 'ATTRIBUTION_ROLE';}
  return $kind==='fact'&&self::directiveDistorted($text,$attrs,$sources)?'ATTRIBUTION_ROLE':'PASS';
 }
 /** A fix the vendor reports without a reliable release number is told in the one fixed sentence. */
 public static function fixTold(stdClass $doc,stdClass $snap):bool {return empty($snap->story_support->fix_origins)||(bool)array_filter($doc->what_to_do,static fn($p)=>self::bare($p->text)===self::fixNotice($snap));}

 // ---- versions
 private static function releases(string $text):array {preg_match_all('/(?<![\w.])[vV]?([0-9]+(?:\.[0-9]+)+)(?![\w]|\.[0-9])(?!\s*(?i:HF|SP|hotfix|update|patch|fix\s?pack|service\s?pack)\s*[0-9])/u',$text,$m);return array_map(static fn($v)=>array_map('intval',explode('.',$v)),$m[1]);}
 private static function compare(array $a,array $b):int {$n=max(count($a),count($b));return array_pad($a,$n,0)<=>array_pad($b,$n,0);}
 /** True when a fixed release lies inside the affected range of the same branch: such a row contradicts itself. */
 public static function fixInside(string $vulnerable,string $fixed):bool {
  $v=self::releases($vulnerable);if(!$v){return false;}$last=self::hit('\b(?:and|or)\s+(?:earlier|prior|older|below|lower)\b|\bthrough\b|\bthru\b|<=|\bup to and including\b',$vulnerable);$before=!$last&&self::hit('\b(?:before|prior to|earlier than|up to|below)\b|<',$vulnerable);
  $top=$v[0];foreach($v as $x){if(self::compare($x,$top)>0){$top=$x;}}$low=count($v)>1&&self::hit('\bthrough\b|\bthru\b|\bbefore\b|>|^\s*[0-9.]+\s*(?:-|–|to)\s*[0-9]',$vulnerable)&&self::compare($v[0],$top)<0?$v[0]:null;
  foreach(self::releases($fixed) as $f){if(array_slice($f,0,2)!==array_slice($top,0,2)){continue;}$c=self::compare($f,$top);$inside=$last?$c<=0:($before?$c<0:(bool)array_filter($v,static fn($x)=>self::compare($f,$x)===0));if($inside&&($low===null||self::compare($f,$low)>=0)){return true;}}return false;
 }
 public static function vendorTexts(stdClass $s):array {$out=[];foreach($s->sources as $src){if($src->role==='vendor_advisory'&&$src->content_truncated===false){foreach($src->fragments as $f){$out[]=$f->text;}}}return $out;}
 /** The releases an official text names as fixed ("fixed in v10.4.18+security-01, v11.2.9+security-01"). */
 public static function toldFixed(array $texts):array {
  $v=self::data()['fixed_releases'];$out=[];foreach($texts as $t){preg_match_all('~'.$v['lead'].'~iu',$t,$leads,PREG_OFFSET_CAPTURE);foreach($leads[0] as [$lead,$at]){if(preg_match('~'.$v['list'].'~iu',substr($t,$at+strlen($lead)),$m)){$out[]=$m[0];}}}return $out;
 }
 public static function rowsContradict(array $rows,array $texts=[]):bool {foreach(self::toldFixed($texts) as $told){foreach($rows as $a){if(self::fixInside(((object)$a)->vulnerable,$told)){return true;}}}foreach($rows as $a){foreach($rows as $b){$a=(object)$a;$b=(object)$b;if($a->component===$b->component&&self::fixInside($a->vulnerable,$b->fixed)){return true;}}}return false;}
 public static function coverRepairs():int {return self::data()['cover_repair']['calls'];}

 /** What the sources leave open is said, not skipped. */
 public static function document(stdClass $doc,stdClass $s):void {
  if(!self::applies($s)){return;}foreach($s->story_support->omissions as $u){if(!in_array($u->fact_key,self::data()['required_unknowns'],true)){continue;}CDCA_C2_Error::need((bool)array_filter($doc->attributions,static fn($a)=>str_starts_with($a->field,'/unknowns/')&&($a->support_id??null)===$u->id),'SUPPORT_UNKNOWN');}
 }
}
