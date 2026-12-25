<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** c2-investigation/2: a vendor's own report from its feed to frozen text blocks. Pure functions: no HTTP, no database, no model, nothing chosen by hand. */
final class CDCA_C2_Investigation_Source {
 private const HEADINGS=['h1','h2','h3','h4','h5','h6'];
 private const TEXT=['p','li','blockquote'];
 private const SKIP=['script','style','noscript','svg','nav','footer','form','button','aside','table','pre','figure','figcaption','template','iframe','select','video','audio'];
 public static function policy(): array {
  static $d=null;if($d===null){$root=dirname(__DIR__,2).'/resources/c2/group/';$m=json_decode(file_get_contents($root.'manifest.json'),true,32,JSON_THROW_ON_ERROR);$sha=array_column($m['files'],'sha256','path')['investigation-policy.json']??'';
   CDCA_C2_Error::need(is_file($root.'investigation-policy.json')&&!is_link($root.'investigation-policy.json')&&hash_equals($sha,hash_file('sha256',$root.'investigation-policy.json')),'CAPACITY_UNAVAILABLE');$d=json_decode(file_get_contents($root.'investigation-policy.json'),true,32,JSON_THROW_ON_ERROR);}
  return $d;
 }
 /** A pattern of the policy that does not compile, or a text that is no UTF-8, is a fault, never a silent no. */
 public static function hit(string $pattern,string $text): bool {$r=preg_match('~'.$pattern.'~iu',$text);CDCA_C2_Error::need($r!==false,'CAPACITY_UNAVAILABLE');return $r===1;}
 public static function flat(string $s): string {return trim(preg_replace('/[\s\x{00A0}\x{200B}\x{FEFF}]+/u',' ',$s));}
 /** The first part of a feed that is larger than the limit of the transport: its whole entries, newest first, and a closed end. */
 public static function whole(string $xml): string {
  foreach(['item'=>'</channel></rss>','entry'=>'</feed>','url'=>'</urlset>'] as $name=>$end){$at=strrpos($xml,'</'.$name.'>');if($at!==false&&preg_match('/<'.$name.'[\s>]/',$xml)){return substr($xml,0,$at).'</'.$name.'>'.$end;}}
  throw new CDCA_C2_Error('EVIDENCE_INSUFFICIENT');
 }
 /**
  * The entries of a feed: title, address without its tracking query, time of publication. A publisher without a feed has the sitemap of its
  * own site: addresses and the time of the last change (0 when it has none), published 0 and no title; the page says both (page()).
  */
 public static function feed(string $xml,array $publisher): array {
  CDCA_C2_Error::need(!preg_match('/<!DOCTYPE|<!ENTITY/i',substr($xml,0,4096)),'EVIDENCE_INSUFFICIENT');
  $old=libxml_use_internal_errors(true);try{$dom=new DOMDocument();$ok=$dom->loadXML($xml,LIBXML_NONET|LIBXML_NOCDATA|LIBXML_COMPACT);}finally{libxml_clear_errors();libxml_use_internal_errors($old);}CDCA_C2_Error::need($ok,'EVIDENCE_INSUFFICIENT');
  $child=static function(DOMElement $e,array $names):string {foreach($e->childNodes as $c){if($c instanceof DOMElement&&in_array($c->nodeName,$names,true)){$v=self::flat($c->textContent);return $v!==''?$v:self::flat($c->getAttribute('href'));}}return '';};$out=[];$items=[];foreach(['item','entry'] as $name){foreach($dom->getElementsByTagName($name) as $item){$items[]=$item;}}
  $address=static fn(string $url)=>str_starts_with($url,$publisher['article_prefix'])&&$url!==$publisher['article_prefix']&&!preg_match('~[%?#\\\\]|/\.\.?(?:/|$)~',$url);
  if($dom->documentElement->localName==='urlset'){foreach($dom->getElementsByTagName('url') as $u){$url=$child($u,['loc']);if($address($url)){$out[]=['publisher'=>$publisher['id'],'title'=>'','url'=>$url,'published'=>0,'changed'=>(int)strtotime($child($u,['lastmod']))];}}return $out;}
  foreach($items as $item){
   $url=explode('#',explode('?',$child($item,['feedburner:origLink','link']),2)[0],2)[0];$time=strtotime($child($item,['pubDate','published','dc:date','updated']));$title=self::flat(html_entity_decode($child($item,['title']),ENT_QUOTES|ENT_HTML5,'UTF-8'));
   if($title===''||!$time||!$address($url)){continue;}
   $out[]=['publisher'=>$publisher['id'],'title'=>$title,'url'=>$url,'published'=>$time];
  }return $out;
 }
 /** Title and time of publication as the page itself names them, for an address out of a sitemap; null when it does not. */
 public static function page(string $html): ?array {
  $old=libxml_use_internal_errors(true);try{$dom=new DOMDocument();$ok=$dom->loadHTML('<?xml encoding="UTF-8">'.$html,LIBXML_NONET|LIBXML_COMPACT);}finally{libxml_clear_errors();libxml_use_internal_errors($old);}if(!$ok){return null;}
  $title='';$time=0;foreach($dom->getElementsByTagName('meta') as $m){$k=strtolower($m->getAttribute('property').$m->getAttribute('name'));$v=self::flat($m->getAttribute('content'));if($k==='og:title'&&$title===''){$title=$v;}if(in_array($k,['article:published_time','dcterms.date','date','publish-date'],true)&&!$time){$time=(int)strtotime($v);}}
  if(!$time&&preg_match('/"datePublished"\s*:\s*"([^"]{8,40})"/',$html,$m)){$time=(int)strtotime($m[1]);}if($title===''){foreach($dom->getElementsByTagName('h1') as $h){$title=self::flat($h->textContent);break;}}
  $title=self::flat(preg_replace('/ \| [^|]{2,40}$/u','',$title));return $title!==''&&$time>0?['title'=>mb_substr($title,0,300),'published'=>$time]:null;
 }
 /** Leaf text blocks of the article under their headings, without navigation, tables, listings and what follows the report. */
 public static function blocks(string $html,string $title,array $publisher): array {
  $p=self::policy()['page'];$old=libxml_use_internal_errors(true);try{$dom=new DOMDocument();$ok=$dom->loadHTML('<?xml encoding="UTF-8">'.$html,LIBXML_NONET|LIBXML_COMPACT);}finally{libxml_clear_errors();libxml_use_internal_errors($old);}CDCA_C2_Error::need($ok,'EVIDENCE_INSUFFICIENT');
  $all=[];$walk=static function(DOMNode $n)use(&$walk,&$all):void {
   foreach($n->childNodes as $c){if(!$c instanceof DOMElement||in_array($c->nodeName,self::SKIP,true)||preg_match('/(?:^|\s)(?:nav|navigation|menu|footer|sidebar|breadcrumbs?|related(?:-(?:posts?|articles?|content))?|share|social|cookies?|newsletter|subscribe)(?:$|\s)/i',$c->getAttribute('class').' '.$c->getAttribute('id'))){continue;}
    if(in_array($c->nodeName,self::HEADINGS,true)){$t=self::flat($c->textContent);if($t!==''){$all[]=['h'.$c->nodeName[1],$t];}continue;}
    if(in_array($c->nodeName,self::TEXT,true)){$inner=false;foreach($c->childNodes as $x){$inner=$inner||$x instanceof DOMElement&&in_array($x->nodeName,['p','ul','ol','li'],true);}
     if($inner){$own='';foreach($c->childNodes as $x){if(!($x instanceof DOMElement&&in_array($x->nodeName,['p','ul','ol','li','div'],true))){$own.=$x->textContent;}}$own=self::flat($own);if($own!==''){$all[]=[$c->nodeName==='li'?'li':'p',$own];}$walk($c);continue;}
     $t=self::flat($c->textContent);if($t!==''){$all[]=[$c->nodeName==='li'?'li':'p',$t];}continue;}
    $walk($c);
   }};
  $walk($dom);$from=0;$key=static fn(string $t)=>preg_replace('/[^\p{L}\p{N}]+/u','',mb_strtolower($t));
  foreach($all as $i=>[$tag,$t]){if($tag==='h1'&&($key($t)===$key($title)||str_starts_with($key($title),$key($t))||str_starts_with($key($t),$key($title)))){$from=$i+1;}}
  $out=[];$heading='';$skip=0;$words=static fn(string $t)=>preg_match_all('/[\p{L}\p{N}]+/u',$t);
  for($i=$from;$i<count($all);++$i){[$tag,$t]=$all[$i];
   if($tag[0]==='h'&&strlen($tag)===2){$level=(int)$tag[1];if($out&&self::hit($p['stop'],$t)){break;}if($skip>0&&$level>$skip){continue;}$skip=0;if(self::hit($p['skip'],$t)||$words(str_ireplace($publisher['products'],' ',preg_replace('/\([^)]*\)/u',' ',$t)))<2&&$words($t)>=2){$skip=$level;continue;}$heading=mb_substr($t,0,200);continue;}
   if(!$out&&self::hit($p['stop'],$heading)){$heading='';}
   if($skip>0||!$out&&($words($t)<12||!preg_match('/[.!?:]$/u',$t))||$words($t)<4||mb_strlen($t)>$p['block_most']){continue;}
   if($out&&end($out)['text']===$t){continue;}$out[]=['id'=>'B'.(count($out)+1),'kind'=>$tag==='li'?'li':'p','heading'=>$heading,'text'=>$t];if(count($out)>=$p['blocks_most']){break;}
  }return $out;
 }
 public static function sentences(array $blocks): array {$out=[];foreach($blocks as $b){foreach(preg_split('/(?<=[.!?])\s+(?=["“]?\p{Lu})/u',$b['text']) as $s){if(preg_match_all('/[\p{L}\p{N}]+/u',$s)>=6){$out[]=$s;}}}return $out;}
 public static function cves(string $text): array {preg_match_all('/\bCVE-[0-9]{4}-[0-9]{4,}\b/i',$text,$m);return array_values(array_unique(array_map('strtoupper',$m[0])));}
 /** Flaws the report is about: they belong to the articles about vulnerabilities. */
 public static function central(string $title,array $blocks): array {
  $text=implode("\n",array_column($blocks,'text'));$lead=$title."\n".implode("\n",array_column(array_slice($blocks,0,4),'text'));$least=self::policy()['post']['cve_central_mentions'];
  return array_values(array_filter(self::cves($text."\n".$title),static fn($c)=>stripos($lead,$c)!==false||substr_count(strtoupper($text),$c)>=$least));
 }
 /** Names a headline is about: ARTEX, VAPOR PANDA, UAT-12643, SerDia. */
 public static function names(string $title,array $publisher): array {
  foreach($publisher['voices'] as $v){$title=str_ireplace($v,' ',$title);}preg_match_all('/(?<![\w-])(?:\p{Lu}[\p{Lu}\p{N}]{3,}(?: \p{Lu}{3,})*|\p{Lu}[\p{L}]*-?[0-9]{3,}|\p{Lu}\p{Ll}+\p{Lu}\p{L}+)(?![\w-])/u',$title,$m);return array_values(array_unique($m[0]));
 }
 /** Names a report keeps coming back to (three times or more): the attackers, their tools, their campaign. Everyday names of the trade do not count. */
 public static function central_names(string $title,array $blocks,array $publisher): array {
  $text=$title."\n".implode("\n",array_column($blocks,'text'));preg_match_all('/(?<![\w-])(?:\p{Lu}[\p{Lu}\p{N}]{3,}(?: \p{Lu}{3,})*|\p{Lu}[\p{L}]*-?[0-9]{3,}|\p{Lu}\p{Ll}+\p{Lu}\p{L}+)(?![\w-])/u',$text,$m);
  $skip=array_map('mb_strtolower',array_merge(self::policy()['post']['common_names'],$publisher['voices'],$publisher['products'],[$publisher['name']]));$out=[];
  foreach(array_count_values($m[0]) as $n=>$k){$n=(string)$n;if($k>=3&&!in_array(mb_strtolower($n),$skip,true)&&!preg_match('/^(?:CVE|RFC|KB|SHA|MD|TA0|T[0-9])/',$n)){$out[]=$n;}}sort($out,SORT_STRING);return array_slice($out,0,60);
 }
 /** Two reports tell the same attack when they share at least two such names. A tool many groups use (ARTEX) is one name and no proof. */
 public static function same_attack(array $a,array $b): bool {return count(array_intersect($a,$b))>=self::policy()['post']['same_attack_names'];}
 /** The publisher praises its product: "X helps you ...", one of its product names, "our platform". */
 public static function pitch(string $s,array $publisher): bool {
  $t=self::policy()['text'];$any=static fn(array $v)=>implode('|',array_map(static fn($x)=>preg_quote($x,'~'),$v));
  return self::hit($t['pitch_own'],$s)||$publisher['products']&&self::hit('(?<!\w)(?:'.$any($publisher['products']).')(?!\w)',$s)||self::hit('(?<!\w)(?:'.$any($publisher['voices']).')(?: \w+){0,3}? '.$t['pitch'].'\b',$s);
 }
 /** How much of a report is the story: sentences that tell what somebody did, sentences about the attack, advice and praise for a product. */
 public static function story(array $blocks,array $publisher): array {
  $r=self::policy()['post'];$out=['sentences'=>0,'deeds'=>0,'attack'=>0,'advice'=>0,'pitch'=>0];
  foreach($blocks as $b){foreach(self::sentences([$b]) as $s){++$out['sentences'];
   if(CDCA_C2_Investigation::advises($b['heading'],$s)){++$out['advice'];continue;}if(self::pitch($s,$publisher)){++$out['pitch'];continue;}
   $d=self::hit($r['deed'],$s);$out['deeds']+=(int)$d;$out['attack']+=(int)($d||self::hit($r['attack'].'|'.$r['victim'],$s));}}
  return $out;
 }
 /** Is this post the publisher's own investigation of an attack? The first reason against it, or null. */
 public static function refusal(array $item,array $publisher,?array $blocks,int $now): ?string {
  $p=self::policy();$r=$p['post'];if($item['published']>$now+300||$item['published']<$now-86400*$p['import']['candidate_age_days']){return 'OUT_OF_WINDOW';}
  if(self::hit($r['title_denied'],$item['title'])){return 'TITLE_NOT_AN_INVESTIGATION';}if($blocks===null){return null;}
  $s=self::sentences($blocks);if(count($s)<$r['sentences_least']){return 'TOO_LITTLE_TEXT';}
  if(self::central($item['title'],$blocks)){return 'VULNERABILITY_TOPIC';}
  $voice='(?:\b(?:we|our (?:[\w()]+ ){0,4}?(?:researchers?|analysts?|teams?|investigations?|analys[ei]s))|(?<!\w)(?:'.implode('|',array_map(static fn($v)=>preg_quote($v,'~'),$publisher['voices'])).')(?: \w+){0,3}?) (?:\w+ ){0,3}?';
  $count=static fn(string $x)=>count(array_filter($s,static fn($q)=>self::hit($x,$q)));
  $own=$count($voice.$r['own_work']);if($own<$r['own_explicit_least']||$count($voice.$r['own_work'].'|'.$r['own_impersonal'])<$r['own_work_least']&&$count($r['others_work'])>0){return 'NOT_OWN_INVESTIGATION';}
  $t=self::story($blocks,$publisher);if($t['attack']<max($r['attack_least'],$r['attack_share']*$t['sentences'])||$count($r['victim'])<$r['victim_least']){return 'NO_ATTACK_ON_VICTIMS';}
  if($count($r['laboratory'])>max($r['laboratory_most'],$r['laboratory_share']*count($s))){return 'LABORATORY_RESEARCH';}
  if($t['deeds']<$r['deeds_least']){return 'TOO_LITTLE_STORY';}$other=$t['advice']+$t['pitch'];
  return $other>$r['advice_share']*$t['sentences']||$other>$r['advice_times']*$t['attack']?'MORE_ADVICE_THAN_STORY':null;
 }
}
