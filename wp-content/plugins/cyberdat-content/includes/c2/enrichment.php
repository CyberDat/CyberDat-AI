<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/scope.php';
require_once __DIR__.'/vendor.php';
require_once __DIR__.'/vendor-http.php';
require_once __DIR__.'/source-text.php';
require_once __DIR__.'/bulletin-text.php';
require_once __DIR__.'/cna.php';

/** Server-sealed, job/source-bound artifact; never a worker upload or public route. */
final class CDCA_C2_Enrichment {
    private static function clean(string $s,int $max=64000): string {
        CDCA_C2_Error::need(mb_check_encoding($s,'UTF-8')&&mb_strlen($s)<=$max,'EVIDENCE_INSUFFICIENT');
        CDCA_C2_Error::need(!preg_match('/\bBearer\s+[\"\x27]?(?:(?=\S*\d)[\w.~+\/=-]{16,}|[\w.~+\/=-]{32,})|(?:password|api[_-]?key|secret|access[_-]?token|authorization)["\x27]?\s*[:=]\s*["\x27]?[A-Za-z0-9_+\/-]{8,}/iu',$s),'EVIDENCE_INSUFFICIENT');
        return $s;
    }
    private static function strings(mixed $v): array {
        if(is_string($v)){return [$v];}$out=[];if(is_array($v)){foreach($v as $x){$out=array_merge($out,self::strings($x));}}return $out;
    }
    private static function plain(string $html): string {
        return trim(html_entity_decode(strip_tags($html),ENT_QUOTES|ENT_HTML5,'UTF-8'));
    }
    private static function html(string $body,array $target,string $url=''): array {
        $specific=CDCA_C2_Source_Text::extract($body,$target,$url);if($specific!==null){self::clean($specific['text']);return $specific;}
        // Only addresses of the reviewed registry; the caller's own admission is checked again here.
        CDCA_C2_Error::need(self::registered($url),'EVIDENCE_INSUFFICIENT');
        // Any other approved page: CVE-bound selection from the whole cleaned container (c2-bulletin-text/1).
        $generic=CDCA_C2_Bulletin_Text::html($body,$target);self::clean($generic['text'],256000);return $generic;
    }
    private static function registered(string $url): bool {
        require_once __DIR__.'/story.php';require_once __DIR__.'/editorial-data.php';try{CDCA_C2_Story_HTTP::matchEntry($url,array_column(CDCA_C2_Story::data('source-domains')['entries'],'id'));return true;}catch(CDCA_C2_Error $e){return false;}
    }
    private static function msrcText(array $doc,array $target): array {
        $data=CDCA_C2_Vendor::msrc($doc,$target['cve'],$target['product']);CDCA_C2_Error::need(!isset($data['error']),'EVIDENCE_INSUFFICIENT');
        $full=self::clean(implode("\n",self::strings($doc)));$parts=[];
        foreach(['description'=>'vulnerability_description','fixes'=>'fix','workarounds'=>'workaround'] as $key=>$claim){foreach($data[$key] as $i=>$value){$text=self::plain($value);if($text!==''){$parts[]=['text'=>$text,'locator'=>$data['format'].':'.$claim.':'.$target['cve'].':'.$key.'/'.$i];}}}
        // Product labels are literal values, not invented version ranges or enum numbers.
        if($data['affected']){$parts[]=['text'=>$target['product'],'locator'=>$data['format'].':affected_versions:'.$target['cve'].':ProductTree'];}
        CDCA_C2_Error::need((bool)$parts,'EVIDENCE_INSUFFICIENT');return ['text'=>$full,'parts'=>$parts,'title'=>mb_substr(self::plain($data['description'][0]??$target['product']),0,500),'parsed'=>$data];
    }
    /** Vendor CSAF 2.0 at an address the registry lists for it. */
    public static function csafUrl(string $url): bool {
        $p=parse_url($url);return ($p['scheme']??'')==='https'&&(($p['host']??'')==='api.msrc.microsoft.com'&&preg_match('~^/csaf/advisories/[0-9]{4}/msrc_cve-[0-9]{4}-[0-9]{4,}\.json$~D',$p['path']??'')===1||($p['host']??'')==='www.cisco.com'&&preg_match('~^/\.well-known/csaf/[0-9]{4}/cisco-sa-[a-z0-9-]+\.json$~D',$p['path']??'')===1||self::cisaCsaf($url));
    }
    /** The repository of CISA serves its files as plain text; the publisher of such a file is a coordinator, not the vendor. */
    private static function cisaCsaf(string $url): bool {
        $p=parse_url($url);return ($p['scheme']??'')==='https'&&($p['host']??'')==='raw.githubusercontent.com'&&preg_match('~^/cisagov/CSAF/develop/csaf_files/(?:IT|OT)/white/[0-9]{4}/[a-z0-9-]+\.json$~D',$p['path']??'')===1;
    }
    public static function bulletin(array $response,array $target,string $advisory): array {
        CDCA_C2_Error::need(!isset($response['error']),'EVIDENCE_INSUFFICIENT');$body=$response['body'];$keep=true;
        CDCA_C2_Error::need(mb_check_encoding($body,'UTF-8')&&mb_strlen($body)<=CDCA_C2_HTTP_Codec::policy()['decoded_limit_bytes'],'EVIDENCE_INSUFFICIENT');
        // Page scripts of vendor sites carry credential-shaped configuration. Such a raw page is never stored; its hash stays
        // in the provenance, and the text taken from it passes the unchanged credential check below.
        try{self::clean($body,CDCA_C2_HTTP_Codec::policy()['decoded_limit_bytes']);}catch(CDCA_C2_Error $e){$keep=false;}
        $type=strtolower(trim(explode(';',$response['headers']['content-type']??'')[0]));$host=parse_url($response['url'],PHP_URL_HOST);
        if($host==='api.msrc.microsoft.com'&&!self::csafUrl($response['url'])){
            CDCA_C2_Error::need(in_array($type,['application/json','text/json'],true),'EVIDENCE_INSUFFICIENT');$extracted=self::msrcText(CDCA_C2_Source_JSON::decode($body),$target);
        }elseif(self::csafUrl($response['url'])){$cisa=self::cisaCsaf($response['url']);
            CDCA_C2_Error::need(in_array($type,['application/json','text/json',...($cisa?['text/plain']:[])],true),'EVIDENCE_INSUFFICIENT');$extracted=CDCA_C2_Bulletin_Text::csaf(CDCA_C2_Source_JSON::decode($body),$target,$cisa?'coordinator':'vendor');self::clean($extracted['text'],256000);
        }elseif(($record=CDCA_C2_CNA::cve($response['url']))!==null){
            // The raw record also names finders in its credits: only its hash is kept, and only the used fields go on.
            CDCA_C2_Error::need(in_array($type,['text/plain','application/json'],true),'EVIDENCE_INSUFFICIENT');$extracted=CDCA_C2_CNA::extract(CDCA_C2_Source_JSON::decode($body),$record,$target);self::clean($extracted['text'],256000);$keep=false;
        }else{CDCA_C2_Error::need($type==='text/html','EVIDENCE_INSUFFICIENT');$extracted=self::html($body,$target,$response['url']);
            // A block page is judged by what a reader sees: vendor scripts and newsletter forms name captcha services too.
            CDCA_C2_Error::need(!preg_match('/captcha|access denied|verify you are human/i',$extracted['title']."\n".$extracted['text']),'EVIDENCE_INSUFFICIENT');}
        $detector=CDCA_C2_Vendor::pid($extracted['text']);$now=$response['cached_at']??gmdate('Y-m-d\TH:i:s\Z');$parts=$extracted['parts'];
        foreach($parts as &$part){$part['text']=self::clean($part['text'],12000);}unset($part);CDCA_C2_Error::need(count($parts)<=30,'EVIDENCE_INSUFFICIENT');
        // Re-run PID on exactly the selected candidate assembly and metadata.
        CDCA_C2_Vendor::pid($extracted['title']."\n".implode("\n",array_column($parts,'text')));
        return (isset($extracted['cna_record'])?['cna_record'=>$extracted['cna_record']]:[])+['url'=>$response['url'],'title'=>$extracted['title'],'publisher'=>$target['vendor']??$host,'parts'=>$parts,'original_body'=>$keep?$body:'','original_body_omitted'=>$keep?null:(isset($extracted['cna_record'])?'CVE_RECORD_FIELDS_ONLY':'CREDENTIAL_SHAPED_PAGE_SCRIPT'),'transport_provenance'=>$response['transport_provenance']??null,'wire_body_base64'=>$keep?($response['wire_body_base64']??null):null,'extracted_text'=>$extracted['text'],'extraction'=>$extracted['extraction']??null,'vendor_bulletin'=>['advisory_id'=>$advisory,'retrieved_at'=>$now,'final_url'=>$response['url'],'response_sha256'=>$response['transport_provenance']['wire_sha256']??hash('sha256',$body),'text_sha256'=>hash('sha256',$extracted['text']),'extractor_revision'=>'c2-vendor-text/1','domain_policy_revision'=>'c2-vendor-domains/2','detector'=>$detector]];
    }
    /** Already collected official RSS only; no new fetch or claim of a complete CVRF. */
    private static function storedMsrc(array $legacy,array $target): ?array {
        $matches=[];
        foreach($legacy['evidence']['sources'] as $s){
            if(($s['source']??'')!=='msrc'||($s['source_id']??'')!==$target['cve']||($s['cves']??[])!==[$target['cve']]){continue;}
            if(($s['url']??'')!=='https://msrc.microsoft.com/update-guide/vulnerability/'.$target['cve']||!is_int($s['research_item_id']??null)||$s['research_item_id']<=0){continue;}
            if(($s['content']['extraction_method']??'')!=='research_feed_projection'||($s['content']['content_truncated']??null)===true||!is_string($s['published']??null)||!preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/D',$s['published'])){continue;}
            $title=$s['title']??'';$summary=$s['summary']??'';if(!is_string($title)||!is_string($summary)||mb_strlen($summary)<100){continue;}
            $text=self::clean($title."\n".$summary);if(CDCA_C2_Scope::cves($text)!==[$target['cve']]){continue;}
            $detector=CDCA_C2_Vendor::pid($text);$parts=[['text'=>$title,'locator'=>'research.payload.original_title'],['text'=>$summary,'locator'=>'research.payload.summary']];
            foreach($parts as $part){self::clean($part['text'],12000);}CDCA_C2_Vendor::pid(implode("\n",array_column($parts,'text')));
            $matches[]=['kind'=>'stored_msrc_rss','research_item_id'=>$s['research_item_id'],'source_sha256'=>hash('sha256',cdca_json($s)),'url'=>$s['url'],'published'=>$s['published'],'title'=>$title,'parts'=>$parts,'extracted_text'=>$text,'audit'=>['policy'=>'c2-source-text/1','mode'=>'stored_msrc_rss','monthly_cvrf'=>'not_available_in_input','retrieval'=>'stored_summary','complete_bulletin'=>false,'allowed_format'=>'news_brief','detector'=>$detector,'text_sha256'=>hash('sha256',$text)]];
        }
        CDCA_C2_Error::need(count($matches)<=1,'EVIDENCE_INSUFFICIENT');return $matches[0]??null;
    }
    public static function error(Throwable $e): array {
        $code=$e->getMessage();$known=array_merge(CDCA_C2_HTTP_Codec::policy()['codes'],['EVIDENCE_INSUFFICIENT','CAPACITY_UNAVAILABLE','INPUT_CHANGED','WORKER_FORBIDDEN','INVALID_SCHEMA','HTTP_ERROR','REQUEST_TIMEOUT','RESPONSE_TOO_LARGE','ROBOTS_DENIED','ROBOTS_UNREACHABLE','ROBOTS_INVALID_CRAWL_DELAY','ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET','ENRICHMENT_BUDGET_EXCEEDED']);
        if($e instanceof CDCA_C2_Error&&in_array($code,$known,true)){$safe=$code;}
        elseif($e instanceof CDCA_C2_Error&&$code==='SOURCE_ORIGIN_INVALID'){$safe='CNA_NOT_VENDOR';}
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
                    if($microsoft){continue;}$microsoft=true;
                    // A stored official RSS entry is bounded fallback when no monthly CVRF URL is known.
                    $monthly=false;foreach($urls as $candidate){if(preg_match('~^https://api\.msrc\.microsoft\.com/cvrf/v3\.0/cvrf/[0-9]{4}-[A-Z][a-z]{2}$~D',$candidate)){$monthly=true;}}
                    if(!$monthly){$rss=self::storedMsrc($legacy,$target);if($rss!==null){$sources[]=$rss;continue;}}
                    $index=$http->fetch('https://api.msrc.microsoft.com/cvrf/v3.0/updates/'.$target['cve']);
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
        foreach($p['sources'] as $source){
            if(($source['kind']??'')==='stored_msrc_rss'){
                $matched=false;foreach($legacy['evidence']['sources'] as &$existing){if(($existing['research_item_id']??0)===$source['research_item_id']){CDCA_C2_Error::need(hash_equals(hash('sha256',cdca_json($existing)),$source['source_sha256']),'INPUT_CHANGED');$existing['enrichment_audit']=$source['audit'];$matched=true;break;}}unset($existing);CDCA_C2_Error::need($matched,'INPUT_CHANGED');continue;
            }
            $id='S'.(count($legacy['evidence']['sources'])+1);$source['id']=$id;$source['source']=isset($source['story_registry_entry'])&&!in_array($source['story_role']??'',['vendor_advisory','cve_record'],true)?'story':'vendor';$source['cves']=isset($source['cna_record'])?[$source['cna_record']['cve']]:($p['target']['cve']===null?[]:[$p['target']['cve']]);$source['published']=null;$source['source_updated']=null;$source['authors']=[];$source['content_hash']=$source['vendor_bulletin']['response_sha256']??$source['story_retrieval']['response_sha256'];$source['content']=['level'=>'summary','content_truncated'=>false];$source['research_item_id']=0;
            $legacy['evidence']['sources'][]=$source;foreach($source['parts'] as $part){$legacy['evidence']['fragments'][]=['source_id'=>$id,'text'=>$part['text'],'locator'=>$part['locator'],'evidence_type'=>'official_excerpt','verification_status'=>'unverified'];}
        }
        if(isset($legacy['c2_group'])){foreach($p['sources'] as $source){$transport=$source['transport_provenance']??null;if(is_array($transport)&&$transport['original_url']===$legacy['c2_group']['bulletin_url']){CDCA_C2_Error::need(CDCA_C2_HTTP_Codec::provenance($transport),'SOURCE_ORIGIN_INVALID');$legacy['c2_group']['bulletin_url']=$transport['final_url'];$legacy['c2_group']['bulletin_group_sha256']=hash('sha256',$transport['final_url']."\0".$legacy['c2_group']['product_sha256']);}}}
        return $legacy;
    }
}
