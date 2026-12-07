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
        $drupal=($p['scheme']??'')==='https'&&in_array($host,['drupal.org','www.drupal.org'],true)&&preg_match('~^/sa-core-[0-9]{4}-[0-9]+/?$~iD',$path);
        $vates=($p['scheme']??'')==='https'&&$host==='docs.vates.tech';
        if(!$drupal&&!$vates){return null;}
        $previous=libxml_use_internal_errors(true);
        try{
            $dom=new DOMDocument();self::need($dom->loadHTML('<?xml encoding="UTF-8">'.$body,LIBXML_NONET|LIBXML_NOERROR|LIBXML_NOWARNING));$xp=new DOMXPath($dom);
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
        $text=implode("\n",array_column($parts,'text'));
        self::need(str_contains($text,$product)&&mb_strlen($text)>=100);
        return ['text'=>$text,'parts'=>$parts,'title'=>mb_substr(trim($xp->query('.//h1|.//h2',$article)->item(0)?->textContent??$product),0,500),'extraction'=>['policy'=>'c2-source-text/1','source'=>'drupal-sa-core','container'=>'HTML:'.$article->getNodePath(),'product_alias'=>$target['product']==='Core'?['input'=>'Core','source_value'=>'Drupal core']:null,'selection_applied'=>false,'selected_parts'=>count($parts),'field_blocks'=>$lineage,'field_locators'=>array_map(static fn($v)=>$v['locator'],$fields)]];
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
