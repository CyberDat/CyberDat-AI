<?php
/** What the article page shows beside the text (owner 26.12, mockup of the article): label, first line, "In 30 seconds", key facts.
 *  Everything comes from the document and its frozen facts; a part without data is not there. */
defined('ABSPATH') || exit;

/** The text without citations; {{fact}} becomes its value, a table nothing. */
function cdca_story_plain(string $text,array $facts): string {
 $text=preg_replace_callback('/\{\{([a-z_]+)\}\}/',static function($m)use($facts){$v=$facts[$m[1]]??null;if($m[1]==='affected_table'){return '';}if($m[1]==='kev_date'){return cdca_story_day($v);}return is_array($v)?implode(', ',array_filter($v,'is_string')):(string)$v;},preg_replace('/\s*\[[1-9][0-9]?\]/','',$text));
 return trim(preg_replace('/[ \t]+/',' ',$text));
}
function cdca_story_day(?string $iso,string $format='j F Y'): string {return is_string($iso)&&preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}/',$iso)?gmdate($format,(int)strtotime(substr($iso,0,10).' UTC')):'';}
/** "a", "a or b", "a, b or c". */
function cdca_story_listed(array $xs,string $last=' or '): string {$xs=array_values($xs);$end=array_pop($xs);return $xs?implode(', ',$xs).$last.$end:(string)$end;}
/** The CVEs CISA lists as exploited, those of the article only. */
function cdca_story_exploited(array $snapshot,array $covered): array {
 $out=[];foreach($snapshot['sources']??[] as $s){if(($s['role']??'')!=='cisa_kev'){continue;}foreach($s['fragments']??[] as $f){preg_match_all('/\bCVE-[0-9]{4}-[0-9]{4,}\b/i',(string)$f['text'],$m);foreach($m[0] as $c){$out[strtoupper($c)]=true;}}}
 return array_values(array_filter($covered,static fn($c)=>isset($out[$c])));
}
function cdca_story_has_kev(array $snapshot): bool {return (bool)array_filter($snapshot['sources']??[],static fn($s)=>($s['role']??'')==='cisa_kev');}
/** The rows of the version table when the article shows it: [rows, "[n]" of its paragraph]. */
function cdca_story_table(array $doc,array $facts): array {
 $rows=$facts['affected_table']??null;if(!is_array($rows)||!$rows){return [[],''];}
 foreach($doc['what_to_do']??[] as $p){if(str_contains($p['text'],'{{affected_table}}')){return [$rows,preg_match('/\[[1-9][0-9]?\]/',$p['text'],$m)?$m[0]:''];}}return [[],''];
}
/** Whose name the vendor has, and the product with it in brackets when it does not say so itself. */
function cdca_story_product(array $snapshot): string {
 $product=(string)($snapshot['story_support']['product']??'');$vendor=(string)($snapshot['scope']['target']['vendor']??'');
 return $product===''||$vendor===''||stripos($product,$vendor)!==false?$product:$product.' ('.$vendor.')';
}
/** The line below the headline: that CISA confirms the attacks, and whether there is a fix. */
function cdca_story_dek(array $doc,array $snapshot,array $facts): string {
 $covered=$doc['covered_cves']??array_filter([$snapshot['story_support']['facts']['cve']??null]);$hit=cdca_story_exploited($snapshot,$covered);$out=$hit?'CISA confirms attacks on '.cdca_story_listed($hit,' and ').'.':'';
 $todo=implode(' ',array_map(static fn($p)=>$p['text'],$doc['what_to_do']??[]));
 if(!empty($facts['fixed_versions'])){$out.=' Fixed versions are out.';}elseif(preg_match('/\bnames? no release with the fix\b(?! for them)/',$todo)){$out.=' The official texts name no fixed version.';}
 return trim($out);
}
/** One line on the way out: the fixed releases, else the first sentence of "What to do". */
function cdca_story_fix_line(array $doc,array $facts): string {
 $fixed=array_values(array_filter((array)($facts['fixed_versions']??[]),'is_string'));$first='';
 foreach($doc['what_to_do']??[] as $p){if(cdca_story_remark($p)){continue;}$line=cdca_story_plain($p['text'],$facts);$first=$first===''?$line:$first;if(preg_match('/^[^.:]*\b(?:updat|upgrad|install|fixed|the fix\b)/i',$line)){$first=$line;break;}}
 if($fixed&&count($fixed)<=4&&mb_strlen(implode('',$fixed))<=90){return 'Update to '.cdca_story_listed($fixed).'.';}
 if($fixed){return 'Fixed versions are out: the table below names the one for your version.';}
 $line=preg_split('/(?<=[.!?])\s+(?=[A-Z“])|\n/u',$first)[0]??'';
 // "Microsoft names these updates: <twelve numbers>" is told in full below
 return mb_strlen($line)>150&&($at=mb_strpos($line,':'))!==false?mb_substr($line,0,$at).' (listed under “What to do”).':rtrim($line,':');
}
/** The three lines of "In 30 seconds", each taken from the article or its facts; fewer than two are none. */
function cdca_story_short(array $doc,array $snapshot,array $facts): array {
 if(($doc['schema']??'')==='cyberdat-content-document/7'){$out=array_map(static fn($t)=>cdca_story_plain($t,$facts),$doc['in_short']??[]);
  $first=$doc['what_to_do'][0]??null;if(count($out)===2&&$first&&($first['kind']??'')==='fact'){$out[]=preg_split('/(?<=[.!?])\s+(?=[A-Z“])/u',cdca_story_plain($first['text'],$facts))[0];}
 }else{
  $cards=array_values(array_filter($doc['how_attack_works']??[],static fn($p)=>isset($p['title'])));$line=cdca_story_plain((string)($doc['cover_line']??''),$facts);$gain=$doc['attack_result']??($cards?$cards[count($cards)-1]['text']:'');
  $listed=cdca_story_exploited($snapshot,$doc['covered_cves']??[]);$day=cdca_story_day($facts['kev_date']??null);
  $out=array_values(array_filter([$doc['flaw_line']??'',$gain!==''?$gain:$line]));if(count($out)<2&&$line!==''&&!in_array($line,$out,true)&&$gain!==$line){array_unshift($out,$line);}
  if(count($out)<2&&$listed&&$day!==''){array_unshift($out,'CISA put '.$listed[0].' on its list of exploited flaws on '.$day.'.');}
  $out[]=cdca_story_fix_line($doc,$facts);
 }
 $out=array_map(static fn($t)=>preg_match('/[.!?]$/u',$t)?$t:$t.'.',array_values(array_unique(array_filter($out))));return count($out)>=2?array_slice($out,0,3):[];
}
/** A paragraph of "What to do" that asks nothing of the reader: a deadline of others, that there is no workaround, a remark. */
function cdca_story_remark(array $para): bool {
 // "Acme also says: “Any site that left it open may have been hit.”": a quotation without a word that asks for something
 if(preg_match('/^[^.:“]{2,60} (?:says|writes|adds|adds this advice|also says|also writes):[ \n]*“(.+)/su',$para['text'],$m)===1&&preg_match('/\b(?:should|must|recommend\w*|advis\w*|urg\w*|encourag\w*|need to|needs to|have to|required?)\b|(?:^|[.!?;:]\s+|“|\n(?:- )?|, |\bto |\band |\bor )(?:please |then |also )?(?:ensure|review|check|update|upgrade|install|run|follow|disable|restrict|apply|set|reset|rotate|block|remove|monitor|verify|change|configure|contact|open|turn|search|look|limit|enable|delete|revoke|use|do not|don.t|stop|restart|reboot|isolate|disconnect|replace|migrate|move|download|determine|confirm|audit|harden|implement|maintain|deploy|rebuild|validate|consult|see|refer)\b/iu',$m[1])!==1){return true;}
 return ($para['kind']??'')==='notice'||preg_match('/^(?:US federal agencies |CISA (?:gives|gave) US federal agencies |A warning of CISA|There is no (?:workaround|fixed release)|One text of |The texts of |Not out yet |Not every fix |The fix for versions |Release [^.]* is vulnerable)|^[^.:“]{2,60} (?:offers no workaround|adds a note about the update|on older versions|adds on older versions|on the question of a fix|on what is already done|on who does not have to act)\b/u',$para['text'])===1;
}
/** [label => value] of the box beside the text, only what the facts have. */
function cdca_story_key_facts(array $doc,array $snapshot,array $facts): array {
 $types=['site_takeover'=>'Site takeover','auth_bypass'=>'Login bypass','rce'=>'Code execution','data_exposure'=>'Data exposure','privilege_escalation'=>'Higher privileges','dos'=>'Denial of service','client_script_execution'=>'Script in the browser of a user'];
 if(($doc['schema']??'')==='cyberdat-content-document/7'){$o=$doc['investigation']??[];return array_filter(['Investigation by'=>(string)($o['publisher']??''),'Published'=>cdca_story_day($o['published_at']??null)]);}
 $fixed=preg_split('/\s*[,;·]\s*/u',implode(', ',array_filter((array)($facts['fixed_versions']??[]),'is_string')),-1,PREG_SPLIT_NO_EMPTY);$join=static fn($v,string $by)=>is_array($v)?implode($by,array_filter($v,'is_string')):(string)$v;$impact=isset($doc['impact'])?[$doc['impact']]:array_values(array_filter(array_map(static fn($t)=>$types[$t]??'',$snapshot['story_support']['attack_types']??[])));
 return array_filter(['CVE'=>$join($facts['cve']??'',' · '),'Status'=>cdca_story_has_kev($snapshot)?'Exploited in the wild · CISA KEV':'','Product'=>cdca_story_product($snapshot),'Impact'=>implode('; ',$impact),'Fixed in'=>count($fixed)>4&&!empty($facts['affected_table'])?'See the table':$join($facts['fixed_versions']??'',' · '),'Weakness'=>$join($facts['cwe']??'',', ')],static fn($v)=>$v!=='');
}
/** What a source is, for the list at the end. */
function cdca_story_source_note(array $source,array $facts,array $doc,array $snapshot): string {
 $vendor=(string)($snapshot['scope']['target']['vendor']??'');$day=cdca_story_day($facts['kev_date']??null);
 return match($source['role']??''){
  'cisa_kev'=>'CISA'.($day!==''?', added '.$day:''),'nvd'=>'NIST NVD, vulnerability record','cert_advisory'=>'security advisory',
  'vendor_advisory'=>trim($vendor.(isset($source['cna_record'])||str_contains((string)($source['url']??''),'cvelistV5')?', CVE record':', security advisory'),', '),
  'vendor_investigation'=>trim((string)($doc['investigation']['publisher']??'').', '.cdca_story_day($doc['investigation']['published_at']??null),', '),default=>''};
}
