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
 /** Headings of the sections that say which releases are open and which are safe. */
 private const VERSIONS='~\b(?:affected|vulnerable|impacted|fixed|patched|updated versions?|released versions?|solutions?|resolution|remediation)\b~iu';
 /** How long a product line is maintained; the release such a section recommends need not hold the fix. */
 private const LIFECYCLE='~\bend[ -]of[ -](?:maintenance|life|support|sale)\b|\blife ?cycle\b~iu';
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
  $row=static function(DOMNode $tr):string {$cells=[];foreach($tr->childNodes as $c){if($c instanceof DOMElement&&in_array($c->nodeName,['td','th'],true)){$cells[]=self::cell($c);}}return implode(' ',array_filter($cells,static fn($c)=>$c!==''));};
  $opened=[];$walk=static function(DOMNode $node)use(&$walk,&$out,&$opened,$isBlock,$has,$row):void {
   if($node->nodeName==='tr'){$nested=false;foreach($node->childNodes as $c){if($c instanceof DOMElement&&$c->getElementsByTagName('table')->length>0){$nested=true;}}if(!$nested){$t=$row($node);if($t!==''){$table=$node;while($table!==null&&$table->nodeName!=='table'){$table=$table->parentNode;}$table=$table?->getNodePath()??'';$out[]=['text'=>$t,'locator'=>'HTML:'.$node->getNodePath(),'tag'=>'tr','table'=>$table,'head'=>!isset($opened[$table])];$opened[$table]=true;}return;}}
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
   $title=self::title($xp,$container,$pageTitle,$target,$allowed);$blocks=self::shared($xp,$container,$allowed,$blocks);
   $out=self::select($blocks,$target,$allowed,$title,'HTML:'.$container->getNodePath());$wide=$out['wide'];unset($out['wide']);$out['extraction']['affected_rows']=self::rows($xp,$container,$target,$out['parts'])?:self::paired($xp,$target,$out['parts'],$wide);return ['text'=>$text]+$out;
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
 /** The columns of a version table: [component, affected, fixed, CVE or null] by their place, or null. */
 private static function columns(array $names):?array {
  $find=static function(string $re)use($names):?int {foreach($names as $i=>$n){if(preg_match($re,$n)){return $i;}}return null;};$component=$find('~^(?:version|product|products?(?: name)?|affected products?)$~u');$affected=$find('~^(?:affected|affected versions?|vulnerable versions?|versions? affected)$~u');$fixed=$find('~^(?:solutions?|fixed(?: versions?| in)?|patched versions?|updated version|remediation)$~u');
  // "Product | Component | Version | ... | CVE | ... | Fixed Version": the version column says what is affected, the CVE column whose row it is.
  $goods=$find('~^(?:[a-z]+ )?products?$~u');$plain=$find('~^versions?$~u');$cve=$find('~^cves?(?: ids?)?$~u');if($affected===null&&$goods!==null&&$plain!==null&&$cve!==null){[$component,$affected]=[$goods,$plain];}
  return $component===null||$affected===null||$fixed===null||count(array_unique([$component,$affected,$fixed]))!==3?null:[$component,$affected,$fixed,$cve];
 }
 /** [component, affected, fixed] of a row: "8.0" with "8.0 U3n" beside it means 8.0 before 8.0 U3n. Null: no fix that can be quoted. */
 private static function branch(array $cells,array $at):?array {
  $v=array_map(static fn($i)=>self::cell($cells[$i]),array_slice($at,0,3));$fix=$v[2]===''?null:self::fixedCell($v[2]);if($v[0]===''||$v[1]===''||$fix===null){return null;}
  if(preg_match('~^v?([0-9]+(?:\.[0-9]+)*)((?:\.[xX*])*)$~D',$v[1],$m)&&$fix!==$m[1]&&preg_match('~^v?'.preg_quote($m[1],'~').'(?![0-9])~',$fix)&&!CDCA_C2_Story_Rules::upcoming($v[2])){$v[1].=' before '.$fix;}
  return [$v[0],$v[1],$fix];
 }
 /**
  * One row of a response matrix often stands for several CVEs: "CVE-1, CVE-2, CVE-3 ... Fixed Version". It is about each of them. Read for
  * one, it says the product, the branch and the fix, which are the same for all, and never names another CVE. A row without a fix that
  * can be quoted stays out, and with it the table: rows() sees that one is missing.
  */
 private static function shared(DOMXPath $xp,DOMNode $root,array $allowed,array $blocks):array {
  $place=array_flip(array_column($blocks,'locator'));
  foreach($xp->query('.//table',$root) as $table){$grid=self::grid($xp,$table);$at=self::columns(array_map(static fn($c)=>mb_strtolower(self::flat($c->textContent)),$grid[0]??[]));if($at===null||$at[3]===null){continue;}$paths=self::paths($xp,$table);
   foreach($grid as $r=>$cells){if($r===0||array_diff($at,array_keys($cells))||!isset($place[$paths[$r]])){continue;}$cves=CDCA_C2_Scope::cves($cells[$at[3]]->textContent);if(!array_intersect($cves,$allowed)||!array_diff($cves,$allowed)){continue;}
    $line=self::brief($cells,$at,$allowed);if($line===null||array_diff(CDCA_C2_Scope::cves($line),$allowed)){continue;}$k=$place[$paths[$r]];$blocks[$k]=['text'=>$line,'also'=>array_values(array_diff($cves,$allowed)),'locator'=>$paths[$r].'#template=response-matrix/1','table'=>'','head'=>false]+$blocks[$k];}}
  return $blocks;
 }
 private static function brief(array $cells,array $at,array $allowed):?string {
  $v=self::branch($cells,$at);if($v===null||self::spared($v[1],$v[2])){return null;}
  return "{$v[0]}: affected {$v[1]}; ".(preg_match('~^v?[0-9]~',$v[2])?'fixed in':'solution:')." {$v[2]} (".implode(', ',array_intersect(CDCA_C2_Scope::cves($cells[$at[3]]->textContent),$allowed)).').';
 }
 /** A row that says this release does not have the flaw, in the column of the affected versions or of the fix. */
 private static function spared(string $affected,string $fix):bool {return preg_match('~\bnot (?:affected|applicable|vulnerable)\b~iu',$affected)===1||preg_match('~^(?:not (?:affected|applicable|vulnerable)|unaffected)\.?$~iuD',$fix)===1;}
 /** The rows of a table as the blocks name them. */
 private static function paths(DOMXPath $xp,DOMNode $table):array {return array_map(static fn($r)=>'HTML:'.$r->getNodePath(),iterator_to_array($xp->query('./tr|./thead/tr|./tbody/tr|./tfoot/tr',$table)));}
 /**
  * One bulletin, several CVEs, and one list of releases for all of them: "Affected product versions" and "Solution" name no CVE, and
  * where the CVEs are listed no release is named. Such sections speak for every CVE of the bulletin and are kept whole. As soon as a
  * line or a table with a CVE names a release of its own, the lists may belong to one CVE only, and nothing is taken.
  * Returns section index => heading.
  */
 private static function wide(array $sections,array $target,string $title):array {
  $out=[];$named=self::names($title,$target);
  foreach($sections as $i=>$s){
   if($with=array_keys(array_filter(array_column($s['blocks'],'cves')))){
    // What stands before the first CVE belongs to no CVE, unless the CVE is written under its text (then the section ends with one).
    foreach(end($with)<count($s['blocks'])-1?array_slice($s['blocks'],$with[0]):$s['blocks'] as $b){if($b['tag']==='tr'){if(($b['head']??true)&&preg_match('~\b(?:versions?|releases?|builds?|fixed|patched|solutions?|affected|vulnerable|updates?)\b~iu',$b['text'])){return [];}continue;}
     $t=preg_replace('~CVSS:\S+|\bCVSS\b[^0-9\n]{0,40}(?:v?[0-9]\.[0-9][^0-9\n]{0,20})?[0-9]{1,2}(?:\.[0-9])?|CVE-[0-9]{4}-[0-9]+~iu',' ',$b['text']);if(preg_match('~(?<![\w.])[0-9]+(?:\.[0-9]+)+|\b(?:version|update|build|release)\s+[0-9]~iu',$t)){return [];}}
    continue;}
   $text=implode("\n",array_column($s['blocks'],'text'));if(!preg_match(self::VERSIONS,$s['heading'])||preg_match('~\b(?:not|un)[ -]?(?:affected|vulnerable|impacted)\b~iu',$s['heading'])||!preg_match('/[0-9]/',$text)){continue;}
   $out[$i]=$s['heading'];$named=$named||self::names($text,$target);
  }return $named?$out:[];
 }
 /** Passages of the target CVE(s) and the reasons for everything left out. */
 private static function select(array $blocks,array $target,array $allowed,string $title,string $container):array {
  // Lines written out from fields (template) stand in passages of their own, so that they are never read as sentences of the vendor.
  $sections=[];$last='';foreach($blocks as $b){$heading=in_array($b['tag'],self::HEADINGS,true);if($heading||!$sections||($b['tag']==='template'&&$last!=='template')){$sections[]=['heading'=>$heading?$b['text']:'','blocks'=>[]];}$b['cves']=CDCA_C2_Scope::cves($b['text']);$sections[count($sections)-1]['blocks'][]=$b;$last=$b['tag'];}
  $all=array_values(array_unique(array_merge(CDCA_C2_Scope::cves(implode("\n",array_column($blocks,'text'))),...array_column($blocks,'also'))));$single=!array_diff($all,$allowed);$runs=[];$excluded=[];$scoped=[];$wide=$single?[]:self::wide($sections,$target,$title);$joined=null;
  $drop=static function(array $bs,string $why)use(&$excluded):void {foreach($bs as $b){$excluded[]=['locator'=>$b['locator'],'reason'=>$why,'text_sha256'=>hash('sha256',$b['text'])];}};
  foreach($sections as $at=>$s){$bs=$s['blocks'];
   // The list of the open releases and the list of the safe ones stay together when they follow each other.
   if(isset($wide[$at])){if($joined!==null&&isset($wide[$at-1])){$runs[$joined]['blocks']=array_merge($runs[$joined]['blocks'],$bs);}else{$runs[]=['rank'=>0,'blocks'=>$bs,'own'=>true];$joined=array_key_last($runs);}continue;}$cves=array_values(array_unique(array_merge([],...array_column($bs,'cves'))));$mine=array_intersect($cves,$allowed);$foreign=array_diff($cves,$allowed);$text=implode("\n",array_column($bs,'text'));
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
    // A row of a table is read with the names of its columns.
    foreach(array_keys($take) as $i){if($bs[$i]['tag']==='tr'&&isset($bs[$i]['table'])){foreach($bs as $j=>$b){if(($b['head']??false)&&$b['table']===$bs[$i]['table']&&!$b['cves']&&mb_strlen($b['text'])<=600){$take[$j]=true;}}}}
    ksort($take);$group=[];$last=null;foreach(array_keys($take) as $i){if($last!==null&&$i!==$last+1&&(($bs[$last]['table']??'')===''||($bs[$i]['table']??null)!==$bs[$last]['table'])){$runs[]=['rank'=>0,'blocks'=>$group,'own'=>true];$group=[];}$group[]=$bs[$i];$last=$i;}if($group){$runs[]=['rank'=>0,'blocks'=>$group,'own'=>true];}
    $rest=array_values(array_diff_key($bs,$take));$drop(array_values(array_filter($rest,static fn($b)=>$b['cves'])),'FOREIGN_CVE');$rest=array_values(array_filter($rest,static fn($b)=>!$b['cves']));
   }elseif(preg_match(self::LIFECYCLE,$s['heading'])){$drop($bs,'NON_TARGET_OR_SECONDARY_BLOCK');continue;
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
  // What says which release is open and which is safe is never the passage that does not fit.
  $first=static fn($i)=>preg_match(self::VERSIONS,in_array($runs[$i]['blocks'][0]['tag'],self::HEADINGS,true)?$runs[$i]['blocks'][0]['text']:'')?0:1;
  $order=array_keys($runs);usort($order,static fn($a,$b)=>[$runs[$a]['rank'],$first($a),$a]<=>[$runs[$b]['rank'],$first($b),$b]);$chosen=[];
  foreach($order as $i){foreach(self::pack($runs[$i]['blocks']) as $n=>$part){$len=mb_strlen($part['text']);if($len>self::MAX_PART||$used+$len>self::MAX_SELECTED||count($chosen)>=self::MAX_PARTS-1){$excluded[]=['locator'=>$part['locator'],'reason'=>'SELECTION_LIMIT','text_sha256'=>hash('sha256',$part['text'])];continue;}$used+=$len;$chosen[]=[$i,$n,$part,$runs[$i]['own']||$single];}}
  self::need((bool)$chosen);usort($chosen,static fn($a,$b)=>[$a[0],$a[1]]<=>[$b[0],$b[1]]);foreach($chosen as [$i,$n,$part,$own]){$parts[]=$part;if($own){$scoped[]=$part['locator'];}}
  return ['parts'=>$parts,'title'=>mb_substr($title,0,500),'extraction'=>['policy'=>self::POLICY,'source'=>'official-bulletin','container'=>$container,'selection_applied'=>true,'covered_cves'=>$allowed,'page_cves'=>count($all),'selected_parts'=>count($parts),'target_locators'=>array_values(array_unique($scoped)),'excluded'=>$excluded,'affected_rows'=>[]],'wide'=>array_intersect_key(array_map(static fn($s)=>['heading'=>$s['heading'],'tables'=>array_values(array_unique(array_filter(array_column($s['blocks'],'table'))))],$sections),$wide)];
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
 /** Rows of the product tree with the passage that holds their line; a table that lost a line is none. */
 private static function listed(array $rows,array $parts):array {
  foreach($rows as &$r){$r['locator']=null;foreach($parts as $p){if(str_contains($p['text'],$r['line'])){$r['locator']=$p['locator'];break;}}if($r['locator']===null){return [];}}unset($r);return $rows;
 }
 /** The release a solution cell names: one number, "upcoming 7.2.10" for a release that is only announced, or a short sentence without a number ("Migrate to a fixed release"). */
 private static function fixedCell(string $cell):?string {
  $n='(?<![\w.])[0-9]+(?:\.[0-9]+)+(?![\w]|\.[0-9])';$count=preg_match_all('~'.$n.'~u',$cell,$m);if(CDCA_C2_Story_Rules::upcoming($cell)){return $count===1&&preg_match('~\b(?:upcoming|forthcoming|future)\b[^.;]{0,60}?'.$n.'~iu',$cell,$k)===1?$k[0]:(mb_strlen($cell)<=80?$cell:null);}
  // "ESXi-9.0.2.0100-25595025" is one name of a build, not the number inside it.
  if(preg_match('~^[A-Za-z]+-?[0-9][A-Za-z0-9._-]{0,60}$~D',$cell)===1){return $cell;}
  // "8.0 U3n" is not 8.0, and "Async patch to 8.0 U3n" is not an update to it: what belongs to the number stays with it.
  if($count===1&&preg_match('~[0-9] ?(?:u|update|sp|service pack|hf|hot ?fix|patch|fix pack|cu|build)[ -]?[0-9]~iu',$cell)){return mb_strlen($cell)<=80?$cell:null;}
  return $count===1?$m[0][0]:(mb_strlen($cell)<=80&&($count>1||!preg_match('/[0-9]/',$cell))?$cell:null);
 }
 private static function rows(DOMXPath $xp,DOMNode $root,array $target,array $parts):array {
  $torn=false;$out=[];$selected=implode("\n",array_column($parts,'text'));
  foreach($xp->query('.//table',$root) as $table){$grid=self::grid($xp,$table);$at=self::columns(array_map(static fn($c)=>mb_strtolower(self::flat($c->textContent)),$grid[0]??[]));if($at===null){continue;}[$component,$affected,$fixed,$cve]=$at;$allowed=self::allowed($target);$paths=self::paths($xp,$table);
   foreach($grid as $r=>$cells){if($r===0||array_diff([$component,$affected,$fixed],array_keys($cells))||$cells[$component]===$cells[$affected]||$cells[$affected]===$cells[$fixed]){continue;}$v=array_map(static fn($i)=>self::cell($cells[$i]),[$component,$affected,$fixed]);
    if($cve!==null){if(!isset($cells[$cve])||!array_intersect(CDCA_C2_Scope::cves($cells[$cve]->textContent),$allowed)){continue;}}elseif(!self::names($v[0],$target)){continue;}
    if($v[0]===''||$v[1]===''||self::spared($v[1],$v[2])){continue;}
    // The row as it stands in the evidence: whole, without the cells of the row above, or read for this CVE.
    $row=$xp->query(substr($paths[$r],5))->item(0);$whole=self::flat(implode(' ',array_filter(array_map([self::class,'cell'],iterator_to_array($xp->query('./td|./th',$row))),static fn($c)=>$c!=='')));if(str_contains($selected,$whole)){$fix=$v[2]===''?null:self::fixedCell($v[2]);if($fix===null){$torn=true;}else{$out[]=['component'=>$v[0],'vulnerable'=>$v[1],'fixed'=>$fix,'locator'=>$paths[$r],'line'=>$whole];}continue;}
    if($cve===null||!array_diff(CDCA_C2_Scope::cves($cells[$cve]->textContent),$allowed)){continue;}
    $line=self::brief($cells,$at,$allowed);if($line===null){$torn=true;}elseif(str_contains($selected,$line)){[$c,$range,$fix]=self::branch($cells,$at);$out[]=['component'=>$c,'vulnerable'=>$range,'fixed'=>$fix,'locator'=>$paths[$r],'line'=>$line];}}}
  // A table that lost a line would tell the owner of that branch that nothing is wrong: complete or not at all.
  if($torn){$out=[];}
  // The address of a repository is bound to its vendor in the registry, so its package names need not repeat the product.
  foreach($xp->query('.//div[count(./div)=3]',$root) as $box){foreach(self::versionBox($box)??[] as $release){if(str_contains($selected,$release['line'])){$out[]=$release;}}}
  return count($out)>40?[]:$out;
 }
 /** The cells of a table with every span written out: [row => [column => cell]]. */
 private static function grid(DOMXPath $xp,DOMNode $table):array {
  $out=[];$open=[];foreach($xp->query('./tr|./thead/tr|./tbody/tr|./tfoot/tr',$table) as $r=>$row){$line=[];$c=0;foreach($xp->query('./td|./th',$row) as $cell){while(isset($open[$c])&&$open[$c][1]>0){$line[$c]=$open[$c][0];--$open[$c][1];++$c;}
    for($k=max(1,min(20,(int)$cell->getAttribute('colspan')));$k>0;--$k){$line[$c]=$cell;$open[$c]=[$cell,max(1,min(100,(int)$cell->getAttribute('rowspan')))-1];++$c;}}
   for(;isset($open[$c])&&$open[$c][1]>0;++$c){$line[$c]=$open[$c][0];--$open[$c][1];}$out[$r]=$line;}
  return $out;
 }
 /**
  * "Affected versions" and "Solution" as two tables, both with a product and a version column. A row is made only when both lists have
  * the same length and the same products, and every affected entry is closer to its own fix than to any other: complete or not at all.
  */
 private static function paired(DOMXPath $xp,array $target,array $parts,array $wide):array {
  $lists=['affected'=>[],'fixed'=>[]];
  foreach($wide as $section){foreach($section['tables'] as $path){$table=$xp->query($path)->item(0);if($table===null){return [];}$rows=self::grid($xp,$table);$names=array_map(static fn($c)=>mb_strtolower(self::flat($c->textContent)),array_shift($rows)??[]);
    $find=static function(string $re)use($names):?int {foreach($names as $i=>$n){if(preg_match($re,$n)){return $i;}}return null;};$product=$find('~^(?:affected )?(?:products?|software|component)(?: names?)?$~u');$version=$find('~^(?:(?:affected|vulnerable|fixed|patched|updated|product) )?versions?$~u');if($product===null||$version===null){continue;}
    $says=$names[$version].' '.mb_strtolower($section['heading']);$kind=preg_match('~^(?:fixed|patched|updated)~u',$names[$version])?'fixed':(preg_match('~^(?:affected|vulnerable)~u',$names[$version])||preg_match('~\b(?:affected|vulnerable|impacted)\b~u',$says)?'affected':'fixed');
    foreach($rows as $row){if(!isset($row[$product],$row[$version])){return [];}$values=array_values(array_filter(array_map([self::class,'flat'],explode("\x1F",self::lines($row[$version]))),static fn($v)=>$v!==''));$component=self::cell($row[$product]);if($component===''||!$values){return [];}
     foreach($values as $v){$lists[$kind][]=['component'=>$component,'value'=>$v,'locator'=>'HTML:'.$row[$version]->getNodePath()];}}}}
  [$a,$f]=array_values($lists);if(!$a||count($a)!==count($f)||count($a)>40){return [];}
  $near=static function(string $x,string $y):int {$x=mb_strtolower($x);$y=mb_strtolower($y);for($n=0;$n<min(mb_strlen($x),mb_strlen($y))&&mb_substr($x,$n,1)===mb_substr($y,$n,1);++$n);return $n;};$out=[];
  foreach($a as $i=>$one){if($f[$i]['component']!==$one['component']||preg_match('~\bnot (?:affected|applicable|vulnerable)\b~iu',$one['value'])){return [];}
   foreach($f as $j=>$other){if($j!==$i&&$other['component']===$one['component']&&$near($one['value'],$other['value'])>=$near($one['value'],$f[$i]['value'])){return [];}}
   $line=null;foreach($parts as $p){if(str_contains($p['text'],$one['component'])&&str_contains($p['text'],$one['value'])&&str_contains($p['text'],$f[$i]['value'])){$line=$one['value'];break;}}if($line===null){return [];}
   $out[]=['component'=>$one['component'],'vulnerable'=>$one['value'],'fixed'=>$f[$i]['value'],'locator'=>$one['locator'],'line'=>$line];}
  return array_filter($out,static fn($r)=>self::names($r['component'],$target))?$out:[];
 }
 /** The lines of a cell: a line break, a paragraph or an item of a list ends one. */
 private static function lines(DOMNode $n):string {$out='';foreach($n->childNodes as $c){$out.=$c->nodeName==='br'?"\x1F":($c instanceof DOMElement?(in_array($c->nodeName,self::BLOCKS,true)?"\x1F".self::lines($c)."\x1F":self::lines($c)):$c->textContent);}return $out;}
 /**
  * The product tree of a CSAF document says for every product which releases are open ("<16.0.5513") and which one is fixed. Written out
  * like the records of the CVE Program (template csaf-products/1). Rows only when every open release has its own fix; otherwise the
  * products are named and no table is made.
  */
 private static function products(array $doc,array $v):array {
  $leaves=[];$walk=static function(array $branches,string $name,int $depth)use(&$walk,&$leaves):void {self::need($depth<=8);foreach($branches as $b){if(!is_array($b)){continue;}$own=($b['category']??'')==='product_name'?self::flat((string)($b['name']??'')):$name;
    if(is_string($b['product']['product_id']??null)){$leaves[$b['product']['product_id']]=['name'=>$own,'kind'=>(string)($b['category']??''),'release'=>self::flat((string)($b['name']??''))];}if(is_array($b['branches']??null)){$walk($b['branches'],$own,$depth+1);}}};$walk(is_array($doc['product_tree']['branches']??null)?$doc['product_tree']['branches']:[],'',0);
  $pick=static fn(string $k)=>array_values(array_filter(array_map(static fn($id)=>is_string($id)?($leaves[$id]??null):null,is_array($v['product_status'][$k]??null)?$v['product_status'][$k]:[]),static fn($l)=>$l!==null&&$l['name']!==''));
  $open=$pick('known_affected');$fixed=$pick('fixed');if(!$open){return ['lines'=>[],'rows'=>[]];}$rows=[];
  foreach($open as $l){$own=array_values(array_unique(array_column(array_filter($fixed,static fn($f)=>$f['name']===$l['name']&&$f['kind']==='product_version'),'release')));$hit=$l['kind']==='product_version_range'&&preg_match('~^<\s*([0-9]+(?:\.[0-9]+)+)$~D',$l['release'],$m)===1&&in_array($m[1],$own,true)?$m[1]:null;if($hit===null){$rows=[];break;}$rows[$l['name'].' '.$hit]=['component'=>$l['name'],'vulnerable'=>'before '.$hit,'fixed'=>$hit,'line'=>"{$l['name']}: affected before $hit; fixed in $hit."];}
  if($rows&&count($rows)<=40){return ['lines'=>array_column($rows,'line'),'rows'=>array_values($rows)];}
  $names=array_values(array_unique(array_column($open,'name')));$line='Affected products: '.implode(', ',$names).'.';return ['lines'=>mb_strlen($line)<=2500?[$line]:[],'rows'=>[]];
 }
 /** The text of a cell: two lines of it are never glued into one word. */
 private static function cell(DOMNode $n):string {return self::flat(str_replace("\x1F",' ',self::lines($n)));}
 /** CSAF 2.0 of the vendor: the notes and remediations of the target CVE; document notes only when it is the only one. */
 public static function csaf(array $doc,array $target,string $publisher='vendor'):array {
  $allowed=self::allowed($target);self::need($allowed&&is_array($doc['document']??null)&&is_array($doc['vulnerabilities']??null)&&array_is_list($doc['vulnerabilities'])&&($doc['document']['csaf_version']??null)==='2.0'&&($doc['document']['publisher']['category']??null)===$publisher);
  $plain=static function(mixed $s):string {self::need(is_string($s));/* a raised number is a footnote, never a part of the release beside it */$s=preg_replace('~\(?<sup>\s*[0-9a-z*†‡]{1,2}\s*</sup>\)?~iu','',$s);return trim(html_entity_decode(strip_tags(preg_replace('~<(?:br|/p|/li|/tr)[^>]*>~i',"\n",$s)),ENT_QUOTES|ENT_HTML5,'UTF-8'));};
  $rows=[];$whole=[];$dropped=[];
  // A note under the target CVE belongs to it by its place. Where it mentions another CVE only that sentence is left out.
  $add=static function(string $text,string $locator,string $tag,bool $bound=false)use(&$rows,&$whole,&$dropped,$allowed):void {foreach(preg_split('/\R\s*\R|\R/u',$text) as $i=>$line){$line=self::flat($line);if($line===''){continue;}$whole[]=$line;$at='CSAF:'.$locator.'#line='.$i;
    if(!$bound||!array_diff(CDCA_C2_Scope::cves($line),$allowed)){$rows[]=['text'=>$line,'locator'=>$at,'tag'=>$tag];continue;}
    foreach(preg_split('~(?<=[.!?])\s+(?=[\p{Lu}])~u',$line) as $k=>$sentence){if(array_diff(CDCA_C2_Scope::cves($sentence),$allowed)){$dropped[]=['locator'=>"$at;sentence=$k",'reason'=>'FOREIGN_CVE','text_sha256'=>hash('sha256',$sentence)];}else{$rows[]=['text'=>$sentence,'locator'=>"$at;sentence=$k",'tag'=>$tag];}}}};
  $title=self::flat($plain($doc['document']['title']??''));self::need($title!=='');$found=[];$only=!array_diff(array_map(static fn($v)=>strtoupper((string)($v['cve']??'')),$doc['vulnerabilities']),$allowed);
  if($only){foreach($doc['document']['notes']??[] as $i=>$n){if(!in_array($n['category']??'',['summary','description','details','general','faq'],true)){continue;}$add($plain($n['title']??'Note'),"/document/notes/$i/title",'h3');$add($plain($n['text']??''),"/document/notes/$i/text",'p');}}
  $table=null;foreach($doc['vulnerabilities'] as $i=>$v){$cve=strtoupper((string)($v['cve']??''));if(!in_array($cve,$allowed,true)){continue;}self::need(!isset($found[$cve]));$found[$cve]=true;$p="/vulnerabilities/$i";$listed=self::products($doc,$v);
   // Several CVEs of one topic share a table only when it is the same one.
   $table=$table===null||$table===$listed['rows']?$listed['rows']:[];
   $add($cve.' '.$plain($v['title']??$title),$p.'/title','h3');foreach($v['notes']??[] as $j=>$n){$label=$plain($n['title']??'');$text=$plain($n['text']??'');if(($n['category']??'')==='legal_disclaimer'||preg_match('~^(?:assigning cna|affected product comprehensiveness|customer action required)$~iu',$label)){continue;}$add($label!==''?$label.' '.$text:$text,"$p/notes/$j/text",'p',true);}
   $seen=[];foreach($v['remediations']??[] as $j=>$r){$text=$plain($r['details']??'');if(!in_array($r['category']??'',['vendor_fix','workaround','mitigation'],true)||$text===''||isset($seen[$text])||count($seen)>=30){continue;}$seen[$text]=true;$add($text,"$p/remediations/$j/details",'p',true);}}
  self::need(count($found)===count($allowed));if($listed['lines']&&count($found)===1){foreach($listed['lines'] as $i=>$line){$rows[]=['text'=>$line,'locator'=>"CSAF:/product_tree#template=csaf-products/1;line=$i",'tag'=>'template'];$whole[]=$line;}}$text=$title."\n".implode("\n",$whole);self::need(mb_strlen($text)>=100&&self::names($text,$target));
  $out=self::select(array_merge([['text'=>$title,'locator'=>'CSAF:/document/title','tag'=>'h1']],$rows),$target,$allowed,$title,'CSAF:/document');$out['extraction']['source']='official-csaf';$out['extraction']['excluded']=array_merge($out['extraction']['excluded'],$dropped);unset($out['wide']);$out['extraction']['affected_rows']=self::flatRows($out['parts'],$target);if(!$out['extraction']['affected_rows']){$out['extraction']['affected_rows']=self::listed($table??[],$out['parts']);$out['extraction']['rows_from']='product-tree';}return ['text'=>$text]+$out;
 }
}
