<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/scope.php';
require_once __DIR__.'/vendor.php';
require_once __DIR__.'/vendor-http.php';

/** Server-sealed, job/source-bound artifact; never a worker upload or public route. */
final class CDCA_C2_Enrichment {
    private static function clean(string $s,int $max=64000): string {
        CDCA_C2_Error::need(mb_check_encoding($s,'UTF-8')&&mb_strlen($s)<=$max,'EVIDENCE_INSUFFICIENT');
        CDCA_C2_Error::need(!preg_match('/\bBearer\s+\S+|(?:password|api[_-]?key|secret|access[_-]?token|authorization)["\x27]?\s*[:=]\s*["\x27]?[A-Za-z0-9_+\/-]{8,}/iu',$s),'EVIDENCE_INSUFFICIENT');
        return $s;
    }
    private static function strings(mixed $v): array {
        if(is_string($v)){return [$v];}$out=[];if(is_array($v)){foreach($v as $x){$out=array_merge($out,self::strings($x));}}return $out;
    }
    private static function plain(string $html): string {
        return trim(html_entity_decode(strip_tags($html),ENT_QUOTES|ENT_HTML5,'UTF-8'));
    }
    private static function html(string $body,array $target): array {
        $previous=libxml_use_internal_errors(true);
        try{$dom=new DOMDocument();$dom->loadHTML('<?xml encoding="UTF-8">'.$body,LIBXML_NONET|LIBXML_NOERROR|LIBXML_NOWARNING);$xp=new DOMXPath($dom);$article=$xp->query('//article')->item(0)??$xp->query('//main')->item(0);CDCA_C2_Error::need($article!==null,'EVIDENCE_INSUFFICIENT');
            foreach(iterator_to_array($xp->query('.//script|.//style|.//nav|.//aside|.//footer|.//form|.//noscript',$article)) as $node){$node->parentNode->removeChild($node);}
            $parts=[];foreach($xp->query('.//h1|.//h2|.//h3|.//h4|.//p|.//li',$article) as $node){$text=trim($node->textContent);if($text!==''){$parts[]=['text'=>$text,'locator'=>'HTML:'.$node->getNodePath()];}}
            $text=self::clean(implode("\n",array_column($parts,'text')));CDCA_C2_Error::need(in_array($target['cve'],CDCA_C2_Scope::cves($text),true)&&str_contains($text,$target['product'])&&mb_strlen($text)>=100,'EVIDENCE_INSUFFICIENT');
            return ['text'=>$text,'parts'=>$parts,'title'=>mb_substr($parts[0]['text']??$target['product'],0,500)];
        }finally{libxml_clear_errors();libxml_use_internal_errors($previous);}
    }
    private static function msrcText(array $doc,array $target): array {
        $data=CDCA_C2_Vendor::msrc($doc,$target['cve'],$target['product']);CDCA_C2_Error::need(!isset($data['error']),'EVIDENCE_INSUFFICIENT');
        $full=self::clean(implode("\n",self::strings($doc)));$parts=[];
        foreach(['description'=>'vulnerability_description','fixes'=>'fix','workarounds'=>'workaround'] as $key=>$claim){foreach($data[$key] as $i=>$value){$text=self::plain($value);if($text!==''){$parts[]=['text'=>$text,'locator'=>$data['format'].':'.$claim.':'.$target['cve'].':'.$key.'/'.$i];}}}
        // Product labels are literal values, not invented version ranges or enum numbers.
        if($data['affected']){$parts[]=['text'=>$target['product'],'locator'=>$data['format'].':affected_versions:'.$target['cve'].':ProductTree'];}
        CDCA_C2_Error::need((bool)$parts,'EVIDENCE_INSUFFICIENT');return ['text'=>$full,'parts'=>$parts,'title'=>mb_substr(self::plain($data['description'][0]??$target['product']),0,500),'parsed'=>$data];
    }
    private static function bulletin(array $response,array $target,string $advisory): array {
        CDCA_C2_Error::need(!isset($response['error']),'EVIDENCE_INSUFFICIENT');$body=$response['body'];self::clean($body,2097152);
        $type=strtolower(trim(explode(';',$response['headers']['content-type']??'')[0]));$host=parse_url($response['url'],PHP_URL_HOST);
        if($host==='api.msrc.microsoft.com'){
            CDCA_C2_Error::need(in_array($type,['application/json','text/json'],true),'EVIDENCE_INSUFFICIENT');$extracted=self::msrcText(CDCA_C2_Source_JSON::decode($body),$target);
        }else{CDCA_C2_Error::need($type==='text/html'&&!preg_match('/captcha|access denied|verify you are human/i',$body),'EVIDENCE_INSUFFICIENT');$extracted=self::html($body,$target);}
        $detector=CDCA_C2_Vendor::pid($extracted['text']);$now=gmdate('Y-m-d\TH:i:s\Z');$parts=$extracted['parts'];
        foreach($parts as &$part){$part['text']=self::clean($part['text'],12000);}unset($part);CDCA_C2_Error::need(count($parts)<=30,'EVIDENCE_INSUFFICIENT');
        // Re-run PID on exactly the selected candidate assembly and metadata.
        CDCA_C2_Vendor::pid($extracted['title']."\n".implode("\n",array_column($parts,'text')));
        return ['url'=>$response['url'],'title'=>$extracted['title'],'publisher'=>$target['vendor']??$host,'parts'=>$parts,'original_body'=>$body,'extracted_text'=>$extracted['text'],'vendor_bulletin'=>['advisory_id'=>$advisory,'retrieved_at'=>$now,'final_url'=>$response['url'],'response_sha256'=>hash('sha256',$body),'text_sha256'=>hash('sha256',$extracted['text']),'extractor_revision'=>'c2-vendor-text/1','domain_policy_revision'=>'c2-vendor-domains/2','detector'=>$detector]];
    }
    public static function error(Throwable $e): array {
        $code=$e->getMessage();$known=['EVIDENCE_INSUFFICIENT','CAPACITY_UNAVAILABLE','INPUT_CHANGED','WORKER_FORBIDDEN','INVALID_SCHEMA','HTTP_ERROR','REQUEST_TIMEOUT','RESPONSE_TOO_LARGE','ROBOTS_DENIED','ROBOTS_UNREACHABLE','ROBOTS_INVALID_CRAWL_DELAY','ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET','ENRICHMENT_BUDGET_EXCEEDED'];
        if($e instanceof CDCA_C2_Error&&in_array($code,$known,true)){$safe=$code;}
        elseif($e instanceof CDCA_Error){$safe=match($code){'robots_crawl_delay'=>'ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET','robots_size'=>'ROBOTS_UNREACHABLE','enrichment_dns'=>'ROBOTS_UNREACHABLE',default=>'ENRICHMENT_SOURCE_ERROR'};}
        else{$safe='ENRICHMENT_INTERNAL_ERROR';}
        return ['reason'=>$safe,'retry_after'=>in_array($safe,['ROBOTS_UNREACHABLE','HTTP_ERROR','REQUEST_TIMEOUT','ENRICHMENT_INTERNAL_ERROR'],true)?300:0];
    }
    public static function collect(int $job,array $legacy,array $target,CDCA_C2_Config $config,?CDCA_C2_Vendor_HTTP $http=null,?callable $admission=null): array {
        try{return self::collectChecked($job,$legacy,$target,$config,$http,$admission);}
        catch(Throwable $e){$payload=['schema'=>'cyberdat-c2-vendor-artifact/1','job_id'=>$job,'legacy_sha256'=>hash('sha256',cdca_json($legacy)),'target'=>$target,'sources'=>[],'errors'=>[self::error($e)]];$raw=CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($payload));return ['payload'=>$payload,'seal'=>$config->seal($raw)];}
    }
    private static function collectChecked(int $job,array $legacy,array $target,CDCA_C2_Config $config,?CDCA_C2_Vendor_HTTP $http=null,?callable $admission=null): array {
        CDCA_C2_Scope::target($target,$legacy);$http??=new CDCA_C2_Vendor_HTTP($config->vendorHosts(),$admission);$urls=[];
        foreach($legacy['evidence']['sources'] as $s){foreach(array_merge($s['notes_links']??[],$s['references']??[]) as $url){if(in_array(parse_url($url,PHP_URL_HOST),$config->vendorHosts(),true)){$urls[]=$url;}}}
        $urls=array_values(array_unique($urls));$sources=[];$errors=[];$microsoft=false;
        foreach($urls as $url){
            if(count($sources)>=3){$errors[]=['reason'=>'SOURCE_TRUNCATED'];break;}
            try{
                $host=parse_url($url,PHP_URL_HOST);
                if(in_array($host,['msrc.microsoft.com','api.msrc.microsoft.com'],true)){
                    if($microsoft){continue;}$microsoft=true;$index=$http->fetch('https://api.msrc.microsoft.com/cvrf/v3.0/updates/'.$target['cve']);
                    if(isset($index['error'])){$errors[]=['host'=>$host,'reason'=>$index['error'],'retry_after'=>$index['retry_after']??(in_array($index['error'],['HTTP_ERROR','REQUEST_TIMEOUT'],true)?300:0)];continue;}
                    CDCA_C2_Error::need(in_array(strtolower(explode(';',$index['headers']['content-type']??'')[0]),['application/json','text/json'],true),'EVIDENCE_INSUFFICIENT');$ids=CDCA_C2_Vendor::msrcUpdates(CDCA_C2_Source_JSON::decode($index['body']));$all=[];
                    foreach($ids as $id){$r=$http->fetch('https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/'.$id);if(isset($r['error'])){$errors[]=['host'=>$host,'reason'=>$r['error'],'retry_after'=>$r['retry_after']??(in_array($r['error'],['HTTP_ERROR','REQUEST_TIMEOUT'],true)?300:0)];continue 2;}$all[]=self::bulletin($r,$target,$id);CDCA_C2_Error::need($http->remaining()>0,'ENRICHMENT_BUDGET_EXCEEDED');}
                    // No partial document set becomes a complete MSRC bulletin.
                    $sources=array_merge($sources,$all);
                }else{$r=$http->fetch($url);if(isset($r['error'])){$errors[]=['host'=>$host,'reason'=>$r['error'],'retry_after'=>$r['retry_after']??(in_array($r['error'],['HTTP_ERROR','REQUEST_TIMEOUT'],true)?300:0)];continue;}$bulletin=self::bulletin($r,$target,basename(parse_url($url,PHP_URL_PATH)));CDCA_C2_Error::need($http->remaining()>0,'ENRICHMENT_BUDGET_EXCEEDED');$sources[]=$bulletin;}
            }catch(Throwable $e){$errors[]=array_merge(['host'=>parse_url($url,PHP_URL_HOST)],self::error($e));}
        }
        $payload=['schema'=>'cyberdat-c2-vendor-artifact/1','job_id'=>$job,'legacy_sha256'=>hash('sha256',cdca_json($legacy)),'target'=>$target,'sources'=>$sources,'errors'=>$errors];
        $raw=CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($payload));CDCA_C2_Error::need(strlen($raw)<=8388608,'CAPACITY_UNAVAILABLE');return ['payload'=>$payload,'seal'=>$config->seal($raw)];
    }
    public static function attach(array $legacy,array $artifact,int $job,CDCA_C2_Config $config): array {
        $p=$artifact['payload']??null;CDCA_C2_Error::need(is_array($p)&&($p['schema']??'')==='cyberdat-c2-vendor-artifact/1'&&($p['job_id']??null)===$job&&hash_equals(hash('sha256',cdca_json($legacy)),$p['legacy_sha256']??''),'INPUT_CHANGED');
        CDCA_C2_Error::need($config->verifySeal(CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($p)),$artifact['seal']??''),'INPUT_CHANGED');
        foreach($p['sources'] as $source){$id='S'.(count($legacy['evidence']['sources'])+1);$source['id']=$id;$source['source']='vendor';$source['cves']=[$p['target']['cve']];$source['published']=null;$source['source_updated']=null;$source['authors']=[];$source['content_hash']=$source['vendor_bulletin']['response_sha256'];$source['content']=['level'=>'summary','content_truncated'=>false];$source['research_item_id']=0;
            $legacy['evidence']['sources'][]=$source;foreach($source['parts'] as $part){$legacy['evidence']['fragments'][]=['source_id'=>$id,'text'=>$part['text'],'locator'=>$part['locator'],'evidence_type'=>'official_excerpt','verification_status'=>'unverified'];}
        }
        return $legacy;
    }
}
