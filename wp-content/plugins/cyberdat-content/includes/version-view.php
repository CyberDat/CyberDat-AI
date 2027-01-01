<?php
/**
 * The version table as a reader sees it. The page, "Fixed in" beside it and FIX on the cover all take their versions from here, so
 * that they cannot differ. The frozen rows stay as the source wrote them; this is only their wording: no limit moves.
 */
defined('ABSPATH') || exit;
/** ">=1.74.2, <1.83.7" is "1.74.2 before 1.83.7". A cell that is not made of such limits alone stays as it is. */
function cdca_version_words(string $cell,bool $fixed=false): string {
 if(!preg_match('/[<>=≤≥]/u',$cell)){return $cell;}
 $t=str_replace(['≤','≥','=>','=<','=='],['<=','>=','>=','<=','='],$cell);$n='v?[0-9][0-9A-Za-z.+*_-]*';$one='(<=|>=|<|>|=)\s*('.$n.')';$groups=[];
 foreach(preg_split('/\s*\|\|\s*/',trim($t)) as $part){
  if(!preg_match('/^'.$one.'(?:\s*(?:,|&&?|\band\b)?\s*'.$one.')*$/',$part)){return $cell;}
  preg_match_all('/'.$one.'/',$part,$m,PREG_SET_ORDER);$low=null;
  foreach($m as [,$op,$v]){
   if($op==='='){if($low!==null){return $cell;}$groups[]=$v;}
   elseif($op[0]==='>'){if($low!==null){return $cell;}$low=[$op,$v];}
   else{$groups[]=($low===null?'':($low[0]==='>='?$low[1]:'after '.$low[1]).($low[0]==='>'&&$op==='<'?', ':' ')).($op==='<'?'before ':'through ').$v;$low=null;}
  }
  // The first release with the fix is the fix; an open end of a range has no last version.
  if($low!==null){$groups[]=$low[0]==='>='?($fixed?$low[1]:$low[1].' and later'):'later than '.$low[1];}
 }
 return implode($fixed?', ':'; ',$groups);
}
/**
 * "14.1 before 72.61": some records name a build without the branch it belongs to. That it is a build shows in the table itself: read
 * as releases, every range of the component would reach over its other branches. Then the build is written with its branch, 14.1-72.61.
 */
function cdca_version_branches(array $rows): array {
 $parts=[];foreach($rows as $i=>$r){if(preg_match('/^([0-9]+(?:\.[0-9]+)+)((?: [^0-9]+)?) (before|through) ([0-9]+(?:\.[0-9]+)+)$/Du',$r['vulnerable'],$m)){$parts[$r['component']][$i]=$m;}}
 foreach($parts as $component=>$own){
  if(count(array_filter($rows,static fn($r)=>$r['component']===$component))!==count($own)){continue;}
  $branches=array_unique(array_column($own,1));$top=max(array_map(static fn($b)=>(int)$b,$branches));
  if(count($branches)<2||array_filter($own,static fn($m)=>(int)$m[4]<=$top)){continue;}
  foreach($own as $i=>[,$branch,$words,$until,$build]){
   $rows[$i]['vulnerable']="$branch$words $until $branch-$build";if($rows[$i]['fixed']===$build){$rows[$i]['fixed']="$branch-$build";}
  }
 }
 return $rows;
}
/** The name of the product a component stands for: "artifactory" is JFrog Artifactory, "ADC" of NetScaler is NetScaler ADC. A component with a name of its own keeps it. */
function cdca_version_names(array $rows,array $snapshot): array {
 $product=trim((string)($snapshot['story_support']['product']??''));$vendor=trim((string)($snapshot['scope']['target']['vendor']??''));if($product===''||!$rows){return $rows;}
 $flat=static fn(string $s)=>preg_replace('/[^\p{L}\p{N}]+/u','',mb_strtolower($s));$family=preg_split('/\s*,\s*|\s+(?:and|or)\s+/u',$product,-1,PREG_SPLIT_NO_EMPTY);$have=array_values(array_unique(array_column($rows,'component')));$names=[];$found=[];
 $said=static function(string $name)use($snapshot): bool {foreach($snapshot['sources']??[] as $s){foreach($s['fragments']??[] as $f){if(preg_match('/(?<![\p{L}\p{N}])'.preg_quote($name,'/').'(?![\p{L}\p{N}])/u',(string)($f['text']??''))){return true;}}}return false;};
 foreach($have as $c){
  $name=$c;$bare=trim((string)preg_replace('/\s*\([^()]*\)$/','',$c));
  // A package of a registry, "argo-cd/server (Go)", when it is the only one and carries the name of the product.
  if($bare!==$c&&count($have)===1&&count($family)===1&&min(strlen($flat($bare)),strlen($flat($product)))>=4&&(str_starts_with($flat($bare),$flat($product))||str_starts_with($flat($product),$flat($bare)))){$name=$product;$found[$c]=true;}
  foreach($family as $member){if($flat($c)===$flat($member)){$name=$member;$found[$c]=true;}}
  if(!isset($found[$c])){
   $whole=array_values(array_filter($family,static fn($m)=>preg_match('/\s'.preg_quote($c,'/').'$/iu',$m)===1));$first=strtok($product,' ');
   if(count($whole)===1){$name=$whole[0];}
   elseif(!str_contains($c,' ')&&stripos($product,$c)===false&&stripos($vendor,$c)===false&&$said($first.' '.$c)){$name=$first.' '.$c;}
   elseif($flat($c)===$flat($vendor)&&count($family)===1&&!str_contains($product,' ')){$name=$c.' '.$product;}
  }
  $names[$c]=$name;
 }
 // One word says little without its maker; but one table does not name the maker in one line and leave it out in the next.
 $short=static fn(string $n)=>!str_contains($n,' ')&&$vendor!==''&&!str_contains($flat($vendor),$flat($n))&&!str_contains($flat($n),$flat($vendor));
 if(count($found)===count($have)&&count(array_filter($names,$short))===count($names)){$names=array_map(static fn($n)=>$vendor.' '.$n,$names);}
 if(count(array_unique($names))!==count($names)){return $rows;}
 foreach($rows as $i=>$r){$rows[$i]['component']=$names[$r['component']];}return $rows;
}
/** Rows of the server and of the worker in one wording. The names of the worker were chosen for the page already. */
function cdca_version_view(array $server,array $worker,array $snapshot): array {
 $words=static fn(array $r)=>['component'=>(string)($r['component']??''),'vulnerable'=>cdca_version_words((string)($r['vulnerable']??'')),'fixed'=>cdca_version_words((string)($r['fixed']??''),true)];
 return cdca_version_branches(array_merge(cdca_version_names(array_map($words,$server),$snapshot),array_map($words,$worker)));
}
/** The releases with the fix, whole and in the order of the table. "Migrate to a fixed release" and an address are none. */
function cdca_version_fixes(array $rows): array {
 $out=[];foreach(array_column($rows,'fixed') as $cell){
  // "1.0.45, 1.3.21" are two releases; "Patch 12, 3.2 and later" is not taken apart.
  $parts=preg_match('/^v?\d[^\s,;]*(?:\s*[,;]\s*v?\d[^\s,;]*)+$/D',$cell)?preg_split('/\s*[,;]\s*/',$cell):[$cell];
  foreach($parts as $v){if(preg_match('/[0-9]/',$v)&&!str_contains($v,'://')&&!preg_match('/^(?:see|migrate|upgrade|update|contact|sources disagree|no fix named)\b|\bpatch(?:es)? (?:to|for) /i',$v)){$out[]=$v;}}
 }
 return array_values(array_unique($out));
}
