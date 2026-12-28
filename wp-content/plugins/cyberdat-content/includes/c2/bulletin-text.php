<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
require_once __DIR__.'/identity-policy.php';require_once __DIR__.'/story-rules.php';require_once dirname(__DIR__).'/own-title.php';
/**
 * Generic CVE-bound extraction of an approved official bulletin (registry /5): HTML without a site parser and CSAF 2.0.
 * Pure: no HTTP. The complete cleaned container goes to PID before anything is selected (caller). Nothing is guessed:
 * a passage belongs to the target CVE only when its section or its own run names that CVE and no other, everything
 * else is listed in extraction.excluded with a reason. No passage is cut.
 */
final class CDCA_C2_Bulletin_Text {
 public const POLICY='c2-bulletin-text/1';
 private const HEADINGS=['h1','h2','h3','h4','h5','h6','dt','summary','caption'];
 private const BLOCKS=['h1','h2','h3','h4','h5','h6','p','li','pre','tr','dt','dd','blockquote','div','section','article','main','table','ul','ol','dl','tbody','thead','header','figure','details','summary','caption','body'];
 private const MAX_PARTS=30;private const MAX_SELECTED=14000;private const MAX_PART=6000;
 private const USEFUL='~\b(?:summary|overview|description|details?|impact|affect|vulnerab|solution|resolution|remediat|mitigat|workaround|fix|patch|recommend|action|exploit|background|issue|update|upgrade|versions?|compromis|indicators?|source$)~iu'; // how to see whether it was used, and who found it: 3 and 7 of 54 real pages (26.12)
 // Sections that carry no evidence of their own; the CVE itself is always kept by the identity line.
 private const ASIDE='~^(?:credits?|acknowledge?ments?|timeline|history|revisions?|references?|related|cve ids?|releases|weakness(?:es)?|severity|about|legal|contact|share|tags?|categories|newsletter|feedback|download|virtual patch|obtaining|support)\b~iu';
 private const GENERAL='~\b(?:update|upgrade|install|apply|recommend\w*|mitigat\w*|workaround)\b|\b(?:these|all)\b[^.]*\bvulnerabilit\w+\b[^.]*\b(?:fixed|resolved|addressed|patched)\b~iu';
 private const DIRECTIVE='~\b(?:update|upgrade|install|patch|apply|fixed|mitigat|workaround|remediat)~iu';
 private static function need(bool $ok):void {CDCA_C2_Error::need($ok,'EVIDENCE_INSUFFICIENT');}
 private static function flat(string $s):string {return trim(preg_replace('/\s+/u',' ',$s));}
 private static function allowed(array $target):array {$a=$target['covered_cves']??($target['cve']===null?[]:[$target['cve']]);self::need(is_array($a)&&count($a)<=CDCA_C2_Identity_Policy::policy()['max_group_cves']&&($target['cve']===null||in_array($target['cve'],$a,true)));return array_values($a);}
 private static function names(string $text,array $target):bool {return CDCA_C2_Identity_Policy::namesProduct($text,$target['product'],$target['family']??null);}
 private static function inline(DOMNode $n):string {if(!$n instanceof DOMElement||$n->getElementsByTagName('br')->length===0){return $n->textContent;}$out='';foreach($n->childNodes as $c){$out.=$c->nodeName==='br'?"\x1F":($c instanceof DOMElement?self::inline($c):$c->textContent);}return $out;}
 /**
  * The version box of a repository advisory: three columns, each a heading (Package, Affected versions, Patched versions) and one
  * line per release branch. The columns are read as table rows only when they have the same number of lines and every fixed
  * release belongs to the branch beside it; otherwise null, and the box stays plain text without rows.
  */
 private static function versionBox(DOMNode $box):?array {
  if($box->nodeName!=='div'){return null;}$columns=[];foreach($box->childNodes as $column){if(!$column instanceof DOMElement){continue;}$head=null;$lines=[];foreach($column->childNodes as $c){if(!$c instanceof DOMElement){continue;}if($head===null){if($c->nodeName!=='h2'){return null;}$head=mb_strtolower(self::flat($c->textContent));}elseif(($t=self::flat($c->textContent))!==''){$lines[]=[$t,$c->getNodePath()];}}if($head===null){return null;}$columns[$head]=$lines;}
  if(array_keys($columns)!==['package','affected versions','patched versions']||count($columns['package'])!==1){return null;}[,$affected,$fixed]=array_values($columns);if(!$affected||count($affected)!==count($fixed)){return null;}
  $major=static fn(string $t)=>preg_match_all('~(?<![\w.])v?([0-9]+)(?:\.[0-9]+)+~u',$t,$m)?$m[1]:[];$out=[];
  foreach($affected as $i=>[$range,$path]){$release=$fixed[$i][0];$a=$major($range);if(!$a||str_contains($release,'<')||preg_match('~[0-9][-+][0-9A-Za-z]~',$release)||!in_array(end($a),$major($release),true)){return null;}$out[]=['component'=>$columns['package'][0][0],'vulnerable'=>$range,'fixed'=>$release,'locator'=>'HTML:'.$path,'line'=>$columns['package'][0][0].' '.$range.' '.$release];}
  return $out;
 }
 /** Leaf text blocks in document order; a table row is one block; inline text around nested blocks is kept once. */
 private static function blocks(DOMNode $root):array {
  $out=[];$isBlock=static fn($n)=>$n instanceof DOMElement&&in_array($n->nodeName,self::BLOCKS,true);
  $has=static function(DOMNode $n)use(&$has,$isBlock):bool {foreach($n->childNodes as $c){if($isBlock($c)||($c instanceof DOMElement&&$has($c))){return true;}}return false;};
  $row=static function(DOMNode $tr):string {$cells=[];foreach($tr->childNodes as $c){if($c instanceof DOMElement&&in_array($c->nodeName,['td','th'],true)){$cells[]=self::flat($c->textContent);}}return implode(' ',array_filter($cells,static fn($c)=>$c!==''));};
  $walk=static function(DOMNode $node)use(&$walk,&$out,$isBlock,$has,$row):void {
   if($node->nodeName==='tr'){$nested=false;foreach($node->childNodes as $c){if($c instanceof DOMElement&&$c->getElementsByTagName('table')->length>0){$nested=true;}}if(!$nested){$t=$row($node);if($t!==''){$out[]=['text'=>$t,'locator'=>'HTML:'.$node->getNodePath(),'tag'=>'tr'];}return;}}
   if(($releases=self::versionBox($node))!==null){$out[]=['text'=>'Package Affected versions Patched versions','locator'=>'HTML:'.$node->getNodePath(),'tag'=>'tr'];foreach($releases as $release){$out[]=['text'=>$release['line'],'locator'=>$release['locator'],'tag'=>'tr'];}return;}
   $tag=$node->nodeName;$buffer='';$index=0;$nested=$has($node);
   $flush=static function()use(&$buffer,&$index,$node,&$out,$tag,$nested):void {$lines=array_values(array_filter(array_map([self::class,'flat'],explode("\x1F",$buffer)),static fn($t)=>$t!==''));foreach($lines as $k=>$t){$nested=$nested||count($lines)>1;$out[]=['text'=>$t,'locator'=>'HTML:'.$node->getNodePath().($nested?'#inline='.($index++):''),'tag'=>$tag,'label'=>!$nested&&mb_strlen($t)<=200&&$node instanceof DOMElement&&($node->getElementsByTagName('strong')->length>0||$node->getElementsByTagName('b')->length>0)];}$buffer='';};
   foreach($node->childNodes as $c){if($isBlock($c)||($c instanceof DOMElement&&$has($c))){$flush();$walk($c);}elseif($c instanceof DOMText||$c instanceof DOMElement){$buffer.=$c->nodeName==='br'?"\x1F":self::inline($c);}}$flush();
  };$walk($root);return $out;
 }
 private static function clean(DOMXPath $xp,DOMNode $root,bool $page):void {
  $query='.//script|.//style|.//nav|.//aside|.//footer|.//form|.//noscript|.//template|.//svg|.//iframe|.//button[not(contains(.,"CVE-"))]';
  foreach(iterator_to_array($xp->query($query,$root)) as $n){$n->parentNode?->removeChild($n);}
  // On a whole page a header is site navigation, unless it holds the title of the bulletin.
  if($page){foreach(iterator_to_array($xp->query('.//header[not(.//h1)]',$root)) as $n){$n->parentNode?->removeChild($n);}}
 }
 public static function html(string $body,array $target):array {
  $allowed=self::allowed($target);$previous=libxml_use_internal_errors(true);
  try{
   $dom=new DOMDocument();self::need($dom->loadHTML('<?xml encoding="UTF-8">'.$body,LIBXML_NONET|LIBXML_NOERROR|LIBXML_NOWARNING));$xp=new DOMXPath($dom);
   $container=null;$pageTitle=self::flat($xp->query('//head/title')->item(0)?->textContent??'');$covers=static fn(string $t)=>!array_diff($allowed,CDCA_C2_Scope::cves($t."\n".$pageTitle))&&self::names($t,$target);
   foreach(['//article','//main','//*[@role="main"]'] as $q){$nodes=array_values(array_filter(iterator_to_array($xp->query($q)),static fn($n)=>$covers($n->textContent)));if(count($nodes)===1){$container=$nodes[0];break;}}
   $page=$container===null;$container??=$xp->query('//body')->item(0);self::need($container!==null);self::clean($xp,$container,$page);
   $blocks=self::blocks($container);
   // Some bulletins name their CVE only in the title of the document.
   if($allowed&&array_diff($allowed,CDCA_C2_Scope::cves($container->textContent))&&CDCA_C2_Scope::cves($pageTitle)){array_unshift($blocks,['text'=>$pageTitle,'locator'=>'HTML:/html/head/title','tag'=>'title']);}
   $text=implode("\n",array_column($blocks,'text'));self::need($blocks&&mb_strlen($text)>=100&&($target['cve']===null?!CDCA_C2_Scope::cves($text):$covers($text)));
   $title=self::title($xp,$container,$pageTitle,$target,$allowed);
   $out=self::select($blocks,$target,$allowed,$title,'HTML:'.$container->getNodePath());$out['extraction']['affected_rows']=self::rows($xp,$container,$target,$out['parts']);return ['text'=>$text]+$out;
  }finally{libxml_clear_errors();libxml_use_internal_errors($previous);}
 }
 /** The heading of the bulletin itself. A page may open with the headings of its menu, so the title of the page and the product decide. */
 private static function title(DOMXPath $xp,DOMNode $container,string $pageTitle,array $target,array $allowed):string {
  $bare=static fn(string $t)=>preg_replace('/[^\p{L}\p{N}]+/u','',mb_strtolower($t));$page=$bare($pageTitle);
  $heads=array_values(array_filter(array_map(static fn($n)=>cdca_own_title($n->textContent),iterator_to_array($xp->query('.//h1',$container))),static fn($t)=>$t!==''));
  $inPage=static fn(string $t)=>mb_strlen($t)>=8&&str_contains($page,$bare($t));
  $rules=[static fn($t)=>(bool)array_intersect(CDCA_C2_Scope::cves($t),$allowed),static fn($t)=>$inPage($t)&&self::names($t,$target),$inPage,static fn($t)=>self::names($t,$target),static fn($t)=>true];
  foreach(count($heads)>1?$rules:[static fn($t)=>true] as $rule){foreach($heads as $t){if($rule($t)){return $t;}}}
  $own=cdca_own_title($pageTitle);return $own!==''?$own:$target['product'];
 }
 /** Passages of the target CVE(s) and the reasons for everything left out. */
 private static function select(array $blocks,array $target,array $allowed,string $title,string $container):array {
  $sections=[];foreach($blocks as $b){$heading=in_array($b['tag'],self::HEADINGS,true);if($heading||!$sections){$sections[]=['heading'=>$heading?$b['text']:'','blocks'=>[]];}$b['cves']=CDCA_C2_Scope::cves($b['text']);$sections[count($sections)-1]['blocks'][]=$b;}
  $all=CDCA_C2_Scope::cves(implode("\n",array_column($blocks,'text')));$single=!array_diff($all,$allowed);$runs=[];$excluded=[];$scoped=[];
  $drop=static function(array $bs,string $why)use(&$excluded):void {foreach($bs as $b){$excluded[]=['locator'=>$b['locator'],'reason'=>$why,'text_sha256'=>hash('sha256',$b['text'])];}};
  foreach($sections as $s){$bs=$s['blocks'];$cves=array_values(array_unique(array_merge([],...array_column($bs,'cves'))));$mine=array_intersect($cves,$allowed);$foreign=array_diff($cves,$allowed);$text=implode("\n",array_column($bs,'text'));
   if($single&&preg_match(self::ASIDE,$s['heading'])){$drop($bs,'NON_TARGET_OR_SECONDARY_BLOCK');continue;}
   if($single||($mine&&!$foreign)){$rank=$mine?0:(preg_match(self::USEFUL,$s['heading'])||(self::names($text,$target)&&preg_match(self::USEFUL,$text))?1:(preg_match(self::DIRECTIVE,$text)?2:9));if($rank===9){$drop($bs,'NON_TARGET_OR_SECONDARY_BLOCK');continue;}$runs[]=['rank'=>$rank,'blocks'=>$bs,'own'=>(bool)$mine];continue;}
   if($mine){ // several CVEs under one heading: only the run that is provably the target's own
    $content=array_values(array_filter($bs,static fn($b)=>!in_array($b['tag'],['h1','h2','h3','h4','h5','h6'],true)));$bearing=array_keys(array_filter($content,static fn($b)=>(bool)$b['cves']));$first=$bearing[0]??0;$after=$bearing?count($content)-1-end($bearing):0;
    // An item opens with its CVE line (label or first line) or closes with it; any other layout yields the CVE line alone.
    $labels=$bearing&&!array_filter($bearing,static fn($k)=>!($content[$k]['label']??false));$starts=$after>0&&($first===0||$labels);$ends=!$starts&&$after===0&&$first>0;$take=[];
    foreach($bs as $i=>$b){if(!array_intersect($b['cves'],$allowed)||array_diff($b['cves'],$allowed)){continue;}$take[$i]=true;
     if($b['tag']==='tr'){continue;}
     if($starts){for($j=$i+1;$j<count($bs)&&!$bs[$j]['cves'];++$j){$take[$j]=true;}}
     elseif($ends){for($j=$i-1;$j>=0&&!$bs[$j]['cves']&&!in_array($bs[$j]['tag'],['h1','h2','h3','h4','h5','h6'],true);--$j){$take[$j]=true;}}}
    ksort($take);$group=[];$last=null;foreach(array_keys($take) as $i){if($last!==null&&$i!==$last+1){$runs[]=['rank'=>0,'blocks'=>$group,'own'=>true];$group=[];}$group[]=$bs[$i];$last=$i;}if($group){$runs[]=['rank'=>0,'blocks'=>$group,'own'=>true];}
    $rest=array_values(array_diff_key($bs,$take));$drop(array_values(array_filter($rest,static fn($b)=>$b['cves'])),'FOREIGN_CVE');$rest=array_values(array_filter($rest,static fn($b)=>!$b['cves']));
   }else{$rest=$bs;$with=array_values(array_filter($rest,static fn($b)=>$b['cves']));$drop($with,'FOREIGN_CVE');$rest=array_values(array_filter($rest,static fn($b)=>!$b['cves']));}
   // A line of a multi-CVE page without any CVE counts only when it names the product and says what to do; next to
   // other CVEs it may not carry a version either: that release could fix one of them.
   // A call to update without any release speaks for the whole bulletin.
   foreach($rest as $b){if(!preg_match('~[0-9]\.[0-9]~',$b['text'])&&mb_strlen($b['text'])>=40&&preg_match('~\brecommends?\b[^.]*\b(?:users|customers|administrators|installation|everyone)\b[^.]*\b(?:updat|upgrad|install|appl)~iu',$b['text'])){$runs[]=['rank'=>1,'blocks'=>[$b],'own'=>true];continue;}if((!$foreign||!preg_match('~[0-9]\.[0-9]~',$b['text']))&&self::names($b['text'],$target)&&mb_strlen($b['text'])>=40&&preg_match(self::GENERAL,$b['text'])){$runs[]=['rank'=>1,'blocks'=>[$b],'own'=>false];}else{$drop([$b],'AMBIGUOUS_SCOPE');}}
  }
  $parts=[];$used=0;
  // The identity line: a passage that names the product and one that names every CVE, joined literally with both locators.
  $subject=null;foreach($blocks as $b){if(self::names($b['text'],$target)&&mb_strlen($b['text'])<=600&&!array_diff(CDCA_C2_Scope::cves($b['text']),$allowed)){$subject=['text'=>$b['text'],'locator'=>$b['locator']];break;}}
  if($subject===null&&self::names($title,$target)&&!array_diff(CDCA_C2_Scope::cves($title),$allowed)){$subject=['text'=>$title,'locator'=>$container.'#title'];}
  self::need($subject!==null);$tokens=[];foreach($allowed as $cve){$at=null;foreach($blocks as $b){if(in_array($cve,CDCA_C2_Scope::cves($b['text']),true)){$at=$b['locator'];break;}}self::need($at!==null);$tokens[$cve]=$at;}
  $lead=$subject['text'];$locators=[];foreach($tokens as $cve=>$at){if(!in_array($cve,CDCA_C2_Scope::cves($lead),true)){$lead.=' '.$cve;$locators[]=$at;}}
  $parts[]=['text'=>$lead,'locator'=>$subject['locator'].($locators?'#subject='.implode(',',$locators):'')];$used+=mb_strlen($lead);if($single||!$allowed){$scoped[]=$parts[0]['locator'];}else{$scoped[]=$parts[0]['locator'];}
  $order=array_keys($runs);usort($order,static fn($a,$b)=>[$runs[$a]['rank'],$a]<=>[$runs[$b]['rank'],$b]);$chosen=[];
  foreach($order as $i){foreach(self::pack($runs[$i]['blocks']) as $n=>$part){$len=mb_strlen($part['text']);if($len>self::MAX_PART||$used+$len>self::MAX_SELECTED||count($chosen)>=self::MAX_PARTS-1){$excluded[]=['locator'=>$part['locator'],'reason'=>'SELECTION_LIMIT','text_sha256'=>hash('sha256',$part['text'])];continue;}$used+=$len;$chosen[]=[$i,$n,$part,$runs[$i]['own']||$single];}}
  self::need((bool)$chosen);usort($chosen,static fn($a,$b)=>[$a[0],$a[1]]<=>[$b[0],$b[1]]);foreach($chosen as [$i,$n,$part,$own]){$parts[]=$part;if($own){$scoped[]=$part['locator'];}}
  return ['parts'=>$parts,'title'=>mb_substr($title,0,500),'extraction'=>['policy'=>self::POLICY,'source'=>'official-bulletin','container'=>$container,'selection_applied'=>true,'covered_cves'=>$allowed,'page_cves'=>count($all),'selected_parts'=>count($parts),'target_locators'=>array_values(array_unique($scoped)),'excluded'=>$excluded,'affected_rows'=>[]]];
 }
 /** Consecutive blocks of one run in one part, one source block per line, split only between blocks. */
 private static function pack(array $blocks):array {
  $out=[];foreach($blocks as $b){$last=array_key_last($out);if($last!==null&&mb_strlen($out[$last]['text'])+1+mb_strlen($b['text'])<=3000){$out[$last]['text'].="\n".$b['text'];$out[$last]['blocks'][]=$b['locator'];}else{$out[]=['text'=>$b['text'],'locator'=>$b['locator'],'blocks'=>[$b['locator']]];}}
  return array_map(static fn($p)=>['text'=>$p['text'],'locator'=>$p['locator'].(count($p['blocks'])>1?';blocks='.count($p['blocks']):'')],$out);
 }
 /** Literal rows of a table with an affected and a solution column whose component names the target product. */
 /** A version table a CSAF note holds as one line: "<software> Release First Fixed Release 7.2 7.2.12 7.4 7.4.8". Read whole or not at all. */
 private static function flatRows(array $parts,array $target=[]):array {
  $out=[];$seen=[];$n='(?:[A-Z]{1,3}\.?)?[0-9]+(?:\.[0-9]+)*(?:\([0-9]+\))?(?:-[0-9]+(?:\.[0-9]+)*)?';
  // A star behind a release points to a note below the table; the note is a step of its own.
  $pair='((?:Earlier than )?'.$n.'(?: and (?:earlier|later))?)[*†‡]? (Migrate to a fixed release|Not (?:vulnerable|affected)|'.$n.'(?: (?:Patch|SU|ES|HF)[ ]?[0-9]+)?)[*†‡]*\.?(?: |$)';
  foreach($parts as $part){foreach(explode("\n",$part['text']) as $line){$line=self::flat($line);if(isset($seen[$line])||!preg_match('~^(.{3,160}?) Releases? First Fixed Releases? (.+)$~u',$line,$m)){continue;}$seen[$line]=true;if(!preg_match('~^(?:'.$pair.')+$~u',$m[2])||!str_contains($part['text'],$line)){return [];}
   /* "FTD Software Release and Secure FMC Software": the part that names this product */$own=$m[1];$halves=preg_split('~ Release and ~u',$own);if(count($halves)>1&&$target){$mine=array_values(array_filter($halves,static fn($h)=>self::names($h,$target)||array_filter(preg_split('~\s+and\s+~u',$target['product']),static fn($p)=>str_contains($h,trim($p)))));if(count($mine)===1){$own=$mine[0];}}
   preg_match_all('~'.$pair.'~u',$m[2],$rows,PREG_SET_ORDER);foreach($rows as $r){if(!str_starts_with($r[2],'Not ')){$out[]=['component'=>$own,'vulnerable'=>$r[1],'fixed'=>$r[2],'locator'=>$part['locator'],'line'=>$line];}}}}
  return count($out)>40?[]:$out;
 }
 /** The release a solution cell names: one number, "upcoming 7.2.10" for a release that is only announced, or a short sentence without a number ("Migrate to a fixed release"). */
 private static function fixedCell(string $cell):?string {
  $n='(?<![\w.])[0-9]+(?:\.[0-9]+)+(?![\w]|\.[0-9])';$count=preg_match_all('~'.$n.'~u',$cell,$m);if(CDCA_C2_Story_Rules::upcoming($cell)){return $count===1&&preg_match('~\b(?:upcoming|forthcoming|future)\b[^.;]{0,60}?'.$n.'~iu',$cell,$k)===1?$k[0]:(mb_strlen($cell)<=80?$cell:null);}
  // "ESXi-9.0.2.0100-25595025" is one name of a build, not the number inside it.
  if(preg_match('~^[A-Za-z]+-?[0-9][A-Za-z0-9._-]{0,60}$~D',$cell)===1){return $cell;}
  return $count===1?$m[0][0]:(mb_strlen($cell)<=80&&($count>1||!preg_match('/[0-9]/',$cell))?$cell:null);
 }
 private static function rows(DOMXPath $xp,DOMNode $root,array $target,array $parts):array {
  $torn=false;$out=[];$selected=implode("\n",array_column($parts,'text'));
  foreach($xp->query('.//table',$root) as $table){$rows=$xp->query('.//tr',$table);$head=$rows->item(0);if(!$head){continue;}$names=[];foreach($xp->query('./th|./td',$head) as $c){$names[]=mb_strtolower(self::flat($c->textContent));}
   $find=static function(string $re)use($names):?int {foreach($names as $i=>$n){if(preg_match($re,$n)){return $i;}}return null;};$component=$find('~^(?:version|product|products?(?: name)?|affected products?)$~u');$affected=$find('~^(?:affected|affected versions?|vulnerable versions?|versions? affected)$~u');$fixed=$find('~^(?:solutions?|fixed(?: versions?| in)?|patched versions?|updated version|remediation)$~u');
   // "Product | Component | Version | ... | CVE | ... | Fixed Version": the version column says what is affected, the CVE column whose row it is.
   $goods=$find('~^(?:[a-z]+ )?products?$~u');$plain=$find('~^versions?$~u');$cve=$find('~^cves?(?: ids?)?$~u');if($affected===null&&$goods!==null&&$plain!==null&&$cve!==null){[$component,$affected]=[$goods,$plain];}
   if($component===null||$affected===null||$fixed===null||count(array_unique([$component,$affected,$fixed]))!==3){continue;}
   foreach($rows as $row){$cells=$xp->query('./td',$row);if($cells->length!==count($names)){continue;}$v=array_map(static fn($i)=>self::flat($cells->item($i)->textContent),[$component,$affected,$fixed]);$line=self::flat(implode(' ',array_map(static fn($c)=>self::flat($c->textContent),iterator_to_array($cells))));
    $own=$cve!==null?(bool)array_intersect(CDCA_C2_Scope::cves($cells->item($cve)->textContent),self::allowed($target)):self::names($v[0],$target);
    if(!$own||in_array('',$v,true)||preg_match('~\bnot (?:affected|applicable|vulnerable)\b~iu',$v[1])||!str_contains($selected,$line)){continue;}
    $fix=self::fixedCell($v[2]);if($fix===null){$torn=true;continue;}$out[]=['component'=>$v[0],'vulnerable'=>$v[1],'fixed'=>$fix,'locator'=>'HTML:'.$row->getNodePath(),'line'=>$line];}}
  // A table that lost a line would tell the owner of that branch that nothing is wrong: complete or not at all.
  if($torn){$out=[];}
  // The address of a repository is bound to its vendor in the registry, so its package names need not repeat the product.
  foreach($xp->query('.//div[count(./div)=3]',$root) as $box){foreach(self::versionBox($box)??[] as $release){if(str_contains($selected,$release['line'])){$out[]=$release;}}}
  return count($out)>40?[]:$out;
 }
 /** CSAF 2.0 of the vendor: the notes and remediations of the target CVE; document notes only when it is the only one. */
 public static function csaf(array $doc,array $target):array {
  $allowed=self::allowed($target);self::need($allowed&&is_array($doc['document']??null)&&is_array($doc['vulnerabilities']??null)&&array_is_list($doc['vulnerabilities'])&&($doc['document']['csaf_version']??null)==='2.0'&&($doc['document']['publisher']['category']??null)==='vendor');
  $plain=static function(mixed $s):string {self::need(is_string($s));/* a raised number is a footnote, never a part of the release beside it */$s=preg_replace('~\(?<sup>\s*[0-9a-z*†‡]{1,2}\s*</sup>\)?~iu','',$s);return trim(html_entity_decode(strip_tags(preg_replace('~<(?:br|/p|/li|/tr)[^>]*>~i',"\n",$s)),ENT_QUOTES|ENT_HTML5,'UTF-8'));};
  $rows=[];$add=static function(string $text,string $locator,string $tag)use(&$rows):void {foreach(preg_split('/\R\s*\R|\R/u',$text) as $i=>$line){$line=self::flat($line);if($line!==''){$rows[]=['text'=>$line,'locator'=>'CSAF:'.$locator.'#line='.$i,'tag'=>$tag];}}};
  $title=self::flat($plain($doc['document']['title']??''));self::need($title!=='');$found=[];$only=!array_diff(array_map(static fn($v)=>strtoupper((string)($v['cve']??'')),$doc['vulnerabilities']),$allowed);
  if($only){foreach($doc['document']['notes']??[] as $i=>$n){if(!in_array($n['category']??'',['summary','description','details','general','faq'],true)){continue;}$add($plain($n['title']??'Note'),"/document/notes/$i/title",'h3');$add($plain($n['text']??''),"/document/notes/$i/text",'p');}}
  foreach($doc['vulnerabilities'] as $i=>$v){$cve=strtoupper((string)($v['cve']??''));if(!in_array($cve,$allowed,true)){continue;}self::need(!isset($found[$cve]));$found[$cve]=true;$p="/vulnerabilities/$i";
   $add($cve.' '.$plain($v['title']??$title),$p.'/title','h3');foreach($v['notes']??[] as $j=>$n){$label=$plain($n['title']??'');$text=$plain($n['text']??'');if(($n['category']??'')==='legal_disclaimer'||preg_match('~^(?:assigning cna|affected product comprehensiveness|customer action required)$~iu',$label)){continue;}$add($label!==''?$label.' '.$text:$text,"$p/notes/$j/text",'p');}
   $seen=[];foreach($v['remediations']??[] as $j=>$r){$text=$plain($r['details']??'');if(!in_array($r['category']??'',['vendor_fix','workaround','mitigation'],true)||$text===''||isset($seen[$text])||count($seen)>=30){continue;}$seen[$text]=true;$add($text,"$p/remediations/$j/details",'p');}}
  self::need(count($found)===count($allowed));$text=$title."\n".implode("\n",array_column($rows,'text'));self::need(mb_strlen($text)>=100&&self::names($text,$target));
  $out=self::select(array_merge([['text'=>$title,'locator'=>'CSAF:/document/title','tag'=>'h1']],$rows),$target,$allowed,$title,'CSAF:/document');$out['extraction']['source']='official-csaf';$out['extraction']['affected_rows']=self::flatRows($out['parts'],$target);return ['text'=>$text]+$out;
 }
}
