<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

/** Inert, host/path-bound extraction. No HTTP, PID options or wire-policy changes. */
final class CDCA_C2_Source_Text {
    private static function has(string $class): string {return 'contains(concat(" ",normalize-space(@class)," ")," '.$class.' ")';}
    private static function need(bool $ok): void {CDCA_C2_Error::need($ok,'EVIDENCE_INSUFFICIENT');}
    private static function part(DOMNode $node): array {return ['text'=>trim($node->textContent),'locator'=>'HTML:'.$node->getNodePath()];}
    private static function blocks(DOMXPath $xp,DOMNode $root): array {
        $parts=[];$query='.//h1|.//h2|.//h3|.//h4|.//p|.//li|.//pre|.//tr';$tags=['h1','h2','h3','h4','p','li','pre','tr'];
        $walk=static function(DOMNode $node)use(&$walk,&$parts,$xp,$query,$tags): void {
            $block=in_array($node->nodeName,$tags,true);$nested=$node instanceof DOMElement&&$xp->query($query,$node)->length>0;
            if($block&&!$nested){$part=self::part($node);if($part['text']!==''){$part['tag']=$node->nodeName;$parts[]=$part;}return;}
            // Preserve a container block's own inline text around nested blocks, without duplication.
            $buffer='';$index=0;$flush=static function()use(&$buffer,&$index,$node,&$parts,$block): void {if($block&&trim($buffer)!==''){$parts[]=['text'=>trim($buffer),'locator'=>'HTML:'.$node->getNodePath().'#inline='.($index++),'tag'=>$node->nodeName];}$buffer='';};
            foreach($node->childNodes as $child){$childBlock=in_array($child->nodeName,$tags,true);$childNested=$child instanceof DOMElement&&$xp->query($query,$child)->length>0;if($childBlock||$childNested){$flush();$walk($child);}else{$buffer.=$child->textContent;}}$flush();
        };
        $walk($root);return $parts;
    }
    public static function extract(string $body,array $target,string $url): ?array {
        $p=parse_url($url);$host=$p['host']??'';$path=$p['path']??'';
        $drupal=($p['scheme']??'')==='https'&&in_array($host,['drupal.org','www.drupal.org','classic.drupal.org'],true)&&preg_match('~^/sa-(?:core|contrib)-[0-9]{4}-[0-9]+/?$~iD',$path);
        $vates=($p['scheme']??'')==='https'&&$host==='docs.vates.tech';
        $mitel=($p['scheme']??'')==='https'&&$host==='www.mitel.com'&&preg_match('~^/support/security-advisories/mitel-product-security-advisory-misa-[0-9]{4}-[0-9]+/?$~D',$path);
        $barracuda=($p['scheme']??'')==='https'&&$host==='trust.barracuda.com'&&preg_match('~^/security/cve-[0-9]{4}-[0-9]+/?$~iD',$path);
        if(!$drupal&&!$vates&&!$mitel&&!$barracuda){return null;}
        $previous=libxml_use_internal_errors(true);
        try{
            $dom=new DOMDocument();self::need($dom->loadHTML('<?xml encoding="UTF-8">'.$body,LIBXML_NONET|LIBXML_NOERROR|LIBXML_NOWARNING));$xp=new DOMXPath($dom);
            if($barracuda){return self::barracuda($xp,$target,$path);}
            // A bulletin for a joint product ("MiCollab and MiVoice") does not fit the reader made for one product: the general reader has its own conditions.
            if($mitel){try{return self::mitel($xp,$target,$path);}catch(CDCA_C2_Error $e){if(count($target['family']['members']??[])<2){throw $e;}return null;}}
            $nodes=$xp->query($drupal?'//div['.self::has('node-sa').']':'//article');self::need($nodes->length===1);$article=$nodes->item(0);
            foreach(iterator_to_array($xp->query('.//script|.//style|.//nav|.//aside|.//footer|.//form|.//noscript',$article)) as $node){$node->parentNode->removeChild($node);}
            return $drupal?self::drupal($xp,$article,$target):self::vates($xp,$article,$target);
        }finally{libxml_clear_errors();libxml_use_internal_errors($previous);}
    }
    private static function drupal(DOMXPath $xp,DOMNode $article,array $target): array {
        $parts=[];$fields=[];
        foreach(['field-project','drupalorg-sa-date','field-affected-versions','field-sa-cve'] as $name){
            $nodes=$xp->query('.//div['.self::has('field-name-'.$name).']//div['.self::has('field-items').']',$article);self::need($nodes->length===1);$part=self::part($nodes->item(0));self::need($part['text']!=='');$fields[$name]=$part;
        }
        $product=$target['product']==='Core'?'Drupal core':$target['product'];self::need($fields['field-project']['text']===$product);
        self::need(CDCA_C2_Scope::cves($fields['field-sa-cve']['text'])===[$target['cve']]);
        // Metadata divs carry CVE/date/version fields that the generic paragraph selector omits.
        $lineage=[];foreach($xp->query('.//div['.self::has('field-items').']',$article) as $node){
            $blocks=self::blocks($xp,$node);$part=self::part($node);if($blocks){$part['text']=implode("\n",array_column($blocks,'text'));}$parts[]=$part;$lineage[]=['locator'=>$part['locator'],'blocks'=>array_map(static fn($v)=>['locator'=>$v['locator'],'text_sha256'=>hash('sha256',$v['text'])],$blocks)];
        }
        foreach(self::blocks($xp,$article) as $block){$node=$xp->query(explode('#inline=',substr($block['locator'],5))[0])->item(0);if($xp->query('ancestor::div['.self::has('field-items').']',$node)->length===0){$parts[]=['text'=>$block['text'],'locator'=>$block['locator']];}}
        $atoms=[];foreach($parts as $part){$affected=$part['locator']===$fields['field-affected-versions']['locator'];$pattern=$affected?'/(?<![\w.])([0-9]+(?:\.[0-9]+)+)\.[xX](?![\w.])/u':'/\b(?:Drupal(?: core)?|versions?|releases?) +([0-9]+(?:\.[0-9]+)+)\.[xX](?![\w.])/iu';preg_match_all($pattern,$part['text'],$matches,PREG_OFFSET_CAPTURE);foreach($matches[1] as [$value,$byte]){$start=mb_strlen(substr($part['text'],0,$byte));$atoms[]=['locator'=>$part['locator'],'start'=>$start,'end'=>$start+mb_strlen($value),'kind'=>'version','origin'=>$affected?'official affected-versions field':'explicit Drupal/version wildcard branch'];}}
        // The project and the CVE stand in two fields of one advisory: joined literally, with both locators.
        array_unshift($parts,['text'=>$product.' '.$target['cve'],'locator'=>$fields['field-project']['locator'].'#subject='.$fields['field-sa-cve']['locator']]);
        $text=implode("\n",array_column($parts,'text'));
        self::need(str_contains($text,$product)&&mb_strlen($text)>=100);
        return ['text'=>$text,'parts'=>$parts,'title'=>mb_substr(trim($xp->query('.//h1|.//h2',$article)->item(0)?->textContent??$product),0,500),'extraction'=>['policy'=>'c2-source-text/1','source'=>'drupal-sa-core','version_atoms'=>$atoms,'container'=>'HTML:'.$article->getNodePath(),'product_alias'=>$target['product']==='Core'?['input'=>'Core','source_value'=>'Drupal core']:null,'selection_applied'=>false,'selected_parts'=>count($parts),'field_blocks'=>$lineage,'field_locators'=>array_map(static fn($v)=>$v['locator'],$fields)]];
    }
    private static function mitel(DOMXPath $xp,array $target,string $path):array {
        preg_match('/misa-([0-9]{4}-[0-9]+)/D',rtrim($path,'/'),$id);$advisory='MISA-'.$id[1];$roots=$xp->query('//main//section[.//h1[contains(normalize-space(.),"'.$advisory.'")]]');self::need($roots->length===1);$root=$roots->item(0);
        foreach(iterator_to_array($xp->query('.//script|.//style|.//nav|.//aside|.//footer|.//form|.//noscript',$root)) as $node){$node->parentNode->removeChild($node);}
        $allowed=$target['covered_cves']??[$target['cve']];self::need(is_array($allowed)&&count($allowed)>=1&&count($allowed)<=8&&in_array($target['cve'],$allowed,true));
        $literal=static fn(string $text)=>preg_match('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($target['product'],'~').'(?![\p{L}\p{M}\p{N}_])~iu',$text)===1;
        $parts=[];$excluded=[];$count=0;$full=trim($root->textContent);$wanted=[];$rowsOut=[];$recommendation=null;foreach($xp->query('.//p[not(ancestor::table)]',$root) as $candidate){$literalText=self::inline($candidate->textContent);if(preg_match('/^Mitel is recommending customers with affected product versions update\b/u',$literalText)&&!CDCA_C2_Scope::cves($literalText)){$recommendation=['text'=>$literalText,'locator'=>'HTML:'.$candidate->getNodePath()];break;}}
        foreach($xp->query('.//p[not(ancestor::table)]',$root) as $node){$part=self::part($node);$text=trim($part['text']);if($text===''){continue;}++$count;$cves=CDCA_C2_Scope::cves($text);$foreign=array_diff($cves,$allowed);$relevant=!$foreign&&$literal($text)&&($cves||preg_match('/\b(?:harden|upgrade|update|fix|patch|affect|mitigat|restrict)/iu',$text));
            // Multi-product instructions cannot become a MiCollab-only recommendation.
            if(preg_match('/\b(?:MiVoice|MiVB)\b/u',$text)){$relevant=false;}
            if($relevant){$part['text']=preg_replace('/[\r\n\t ]+/u',' ',$text);$parts[]=$part;foreach($cves as $cve){$wanted[$cve]=true;}}
            else{$excluded[]=['locator'=>$part['locator'],'reason'=>$foreign?'FOREIGN_CVE':'NON_TARGET_OR_SECONDARY_BLOCK'];}
        }
        foreach($xp->query('.//table',$root) as $table){$rows=$xp->query('.//tr',$table);$header=$rows->item(0);if(!$header){continue;}$headers=mb_strtoupper(preg_replace('/\s+/u',' ',trim($header->textContent)));if(!str_contains($headers,'VERSION(S) AFFECTED')||!str_contains($headers,'SOLUTION(S) AVAILABLE')){continue;}
            foreach($rows as $row){$cells=$xp->query('./td|./th',$row);if($cells->length!==3){continue;}$name=self::inline($cells->item(0)->textContent);if(CDCA_C2_Identity_Policy::norm($name)!==CDCA_C2_Identity_Policy::norm(CDCA_C2_Identity_Policy::displayProduct($target['product']))){continue;}$text=[];foreach($cells as $cell){$text[]=self::inline($cell->textContent);}$locator='HTML:'.$row->getNodePath().'#cells=0,1,2';$joined=implode(' ',$text);if($recommendation!==null){$joined.=' '.$recommendation['text'];$locator.=';recommendation='.$recommendation['locator'];}$parts[]=['text'=>$joined,'locator'=>$locator];preg_match_all('/\(([0-9]+(?:\.[0-9]+){2,})\)/u',$text[2],$builds);$builds=array_values(array_unique($builds[1]));if(count($builds)===1){$rowsOut[]=['component'=>$name,'vulnerable'=>$text[1],'fixed'=>$builds[0],'locator'=>$locator];}}
        }
        self::need($parts&&count($parts)<=30&&!array_diff($allowed,array_keys($wanted)));$title=trim($xp->query('.//h1',$root)->item(0)->textContent);
        return ['text'=>$full,'parts'=>$parts,'title'=>mb_substr($title,0,500),'extraction'=>['policy'=>'c2-mitel-text/1','source'=>'mitel-misa','container'=>'HTML:'.$root->getNodePath(),'advisory'=>$advisory,'selection_applied'=>true,'original_non_table_parts'=>$count,'selected_parts'=>count($parts),'covered_cves'=>$allowed,'excluded'=>$excluded,'version_table_rule'=>'exact target-product row; cells joined with spaces; no foreign-product row','affected_rows'=>$rowsOut,'common_recommendation'=>$recommendation]];
    }
    private static function inline(string $text):string {return trim(preg_replace('/\s+/u',' ',trim($text)));}
    private static function barracuda(DOMXPath $xp,array $target,string $path):array {
        self::need(strtoupper(basename(rtrim($path,'/')))===$target['cve']);$headings=$xp->query('//main//h1');self::need($headings->length===1);$h=$headings->item(0);$roots=$xp->query('ancestor::div[.//table and .//h2][1]',$h);self::need($roots->length===1);$root=$roots->item(0);
        foreach(iterator_to_array($xp->query('.//script|.//style|.//nav|.//aside|.//footer|.//form|.//noscript',$root)) as $node){$node->parentNode->removeChild($node);}
        $product=null;$subject=null;$productLocator=null;$cveLocator=null;
        foreach($xp->query('.//table',$root) as $table){$map=[];foreach($xp->query('.//tr',$table) as $row){$cells=$xp->query('./td|./th',$row);if($cells->length!==2){continue;}$key=self::inline($cells->item(0)->textContent);$map[$key]=['text'=>self::inline($cells->item(1)->textContent),'locator'=>'HTML:'.$cells->item(1)->getNodePath()];}if(isset($map['CVE'],$map['Affected Product'])){self::need($subject===null);$subject=$map['CVE']['text'];$product=$map['Affected Product']['text'];$productLocator=$map['Affected Product']['locator'];$cveLocator=$map['CVE']['locator'];}}
        self::need(is_string($product)&&CDCA_C2_Scope::cves($subject??'')===[$target['cve']]&&CDCA_C2_Identity_Policy::norm(CDCA_C2_Identity_Policy::displayProduct($product))===CDCA_C2_Identity_Policy::norm(CDCA_C2_Identity_Policy::displayProduct($target['product'])));
        $parts=[['text'=>$product.' '.$subject,'locator'=>$productLocator.'#subject='.$cveLocator]];$excluded=[];$atoms=[];$rowsOut=[];$inScope=false;$section='';$overview=[];
        foreach($xp->query('.//h2|.//h3|.//p[not(ancestor::table)]',$root) as $node){$text=self::inline($node->textContent);if($text===''){continue;}
            if($node->nodeName==='h2'){$section=$text;$inScope=in_array($text,['Overview','Affected Products and Remediation','Guidance'],true);continue;}
            if($node->nodeName==='h3'){if($text==='Indicators of Compromise'){$inScope=false;}continue;}
            $foreign=array_diff(CDCA_C2_Scope::cves($text),[$target['cve']]);if(!$inScope||$foreign){$excluded[]=['locator'=>'HTML:'.$node->getNodePath(),'reason'=>$foreign?'FOREIGN_CVE':'SECONDARY_OR_NON_ARTICLE_SECTION'];continue;}
            $part=['text'=>$product.' '.$text,'locator'=>'HTML:'.$node->getNodePath().'#product='.$productLocator];if($section==='Overview'){$overview[]=$part;continue;}$parts[]=$part;
            preg_match_all('/\b(?:firmware(?: version)?|versions?) +([0-9]+(?:\.[0-9]+)+)\.[xX]\b/u',$part['text'],$matches,PREG_OFFSET_CAPTURE);foreach($matches[1] as [$value,$offset]){$a=mb_strlen(substr($part['text'],0,$offset));$atoms[]=['locator'=>$part['locator'],'start'=>$a,'end'=>$a+mb_strlen($value),'kind'=>'version','origin'=>'explicit firmware/version label before wildcard branch'];}
        }
        foreach($xp->query('.//table',$root) as $table){$rows=$xp->query('.//tr',$table);$header=$rows->item(0);if(!$header){continue;}$names=mb_strtoupper(self::inline($header->textContent));if(!str_contains($names,'FIRMWARE VERSION')||!str_contains($names,'AFFECTED')||!str_contains($names,'PATCH')){continue;}
            foreach($rows as $row){$cells=$xp->query('./td|./th',$row);if($cells->length!==4){continue;}$name=self::inline($cells->item(0)->textContent);if(CDCA_C2_Identity_Policy::norm(CDCA_C2_Identity_Policy::displayProduct($name))!==CDCA_C2_Identity_Policy::norm(CDCA_C2_Identity_Policy::displayProduct($target['product']))){continue;}$version=self::inline($cells->item(1)->textContent);$status=self::inline($cells->item(2)->textContent);$fix=self::inline($cells->item(3)->textContent);if(strcasecmp($status,'Yes')!==0){continue;}$locator='HTML:'.$row->getNodePath().'#cells=0,1,2,3';$part=['text'=>$name.' '.$version.' '.$status.' '.$fix,'locator'=>$locator];$parts[]=$part;
                $offset=mb_strlen($name)+1;preg_match_all('/(?<![\w.])([0-9]+(?:\.[0-9]+)+)\.[xX](?![\w.])/u',$version,$matches,PREG_OFFSET_CAPTURE);foreach($matches[1] as [$value,$byte]){$a=$offset+mb_strlen(substr($version,0,$byte));$atoms[]=['locator'=>$locator,'start'=>$a,'end'=>$a+mb_strlen($value),'kind'=>'version','origin'=>'official Firmware Version table column'];}
                $fixed=$fix;if(preg_match('/(?:firmware )?version ([0-9]+(?:\.[0-9]+){2,})/u',$fix,$build)){$fixed=$build[1];}$rowsOut[]=['component'=>$name,'vulnerable'=>$version,'fixed'=>$fixed,'locator'=>$locator];
            }
        }
        if($overview){$combined=['text'=>self::inline($h->textContent).' '.implode(' ',array_column($overview,'text')),'locator'=>$overview[0]['locator'].';section=Overview'];array_splice($parts,1,0,[$combined]);}
        self::need(count($parts)<=30&&mb_strlen(trim($root->textContent))>=100);
        return ['text'=>trim($root->textContent),'parts'=>$parts,'title'=>mb_substr(self::inline($h->textContent),0,500),'extraction'=>['policy'=>'c2-barracuda-text/1','source'=>'barracuda-advisory','container'=>'HTML:'.$root->getNodePath(),'selection_applied'=>true,'selected_parts'=>count($parts),'subject_cve'=>$subject,'product'=>$product,'product_locator'=>$productLocator,'cve_locator'=>$cveLocator,'version_atoms'=>$atoms,'affected_rows'=>$rowsOut,'excluded'=>$excluded,'overview_lineage'=>array_map(static fn($v)=>['locator'=>$v['locator'],'text_sha256'=>hash('sha256',$v['text'])],$overview)]];
    }
    private static function vates(DOMXPath $xp,DOMNode $article,array $target): array {
        $removed=[];
        foreach(iterator_to_array($xp->query('.//a['.self::has('hash-link').']',$article)) as $node){
            // Remove only an empty local permalink decoration. Other invisible text reaches PID.
            if(preg_match('/^#[A-Za-z0-9_-]+$/D',$node->getAttribute('href'))&&$node->childNodes->length===1&&$node->firstChild instanceof DOMText&&preg_match('/^[#\x{200B}\x20\t\r\n]*$/uD',$node->textContent)){
                $removed[]=['locator'=>'HTML:'.$node->getNodePath(),'text_sha256'=>hash('sha256',$node->textContent)];$node->parentNode->removeChild($node);
            }
        }
        $blocks=self::blocks($xp,$article);$sections=[];$current=null;
        foreach($blocks as $block){
            if(in_array($block['tag'],['h1','h2','h3','h4'],true)||$current===null){$sections[]=['text'=>'','locator'=>$block['locator'],'heading'=>in_array($block['tag'],['h1','h2','h3','h4'],true)?$block['text']:'','blocks'=>[]];$current=count($sections)-1;}
            $sections[$current]['blocks'][]=['locator'=>$block['locator'],'text_sha256'=>hash('sha256',$block['text'])];$sections[$current]['text'].=($sections[$current]['text']===''?'':"\n").$block['text'];
        }
        $text=implode("\n",array_column($sections,'text'));self::need(in_array($target['cve'],CDCA_C2_Scope::cves($text),true)&&str_contains($text,$target['product'])&&mb_strlen($text)>=100);
        $selected=$sections;$excluded=[];
        if(count($sections)>30){
            $selected=[];foreach($sections as $section){$foreign=array_diff(CDCA_C2_Scope::cves($section['text']),[$target['cve']]);$relevant=!$foreign&&(in_array($target['cve'],CDCA_C2_Scope::cves($section['text']),true)||preg_match('/^(?:Summary|Description|Impact|Affected Versions|Resolution|Fix(?:es)?|Mitigations?)$/iD',$section['heading']));
                if($relevant){$selected[]=$section;}else{$excluded[]=['locator'=>$section['locator'],'reason'=>$foreign?'FOREIGN_CVE':'NON_TARGET_SECTION'];}}
            // Never silently take the first 30 or clip an oversized required section.
            self::need($selected&&count($selected)<=30);
        }
        $parts=array_map(static fn($s)=>['text'=>$s['text'],'locator'=>$s['locator']],$selected);
        return ['text'=>$text,'parts'=>$parts,'title'=>mb_substr($sections[0]['heading']??$target['product'],0,500),'extraction'=>['policy'=>'c2-source-text/1','source'=>'vates','container'=>'HTML:'.$article->getNodePath(),'removed_decorations'=>$removed,'selection_applied'=>count($selected)!==count($sections),'original_sections'=>count($sections),'selected_parts'=>count($parts),'excluded_sections'=>$excluded,'sections'=>array_map(static fn($s)=>['locator'=>$s['locator'],'blocks'=>$s['blocks']],$sections)]];
    }
}
