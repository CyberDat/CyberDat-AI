<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/robots.php';
require_once __DIR__.'/http-codec.php';

/** CLI enrichment transport; no caller-supplied headers, proxy, cookies or credentials. */
class CDCA_C2_Vendor_HTTP {
    private int $requests=0;
    private float $started;
    private float $last=0;
    private array $robots=[];
    private array $intervals=[];
    private string $original='';
    private array $chain=[];
    protected static function permittedHosts(): array {return CDCA_C2_Vendor::hosts();}
    public function __construct(private ?array $allowed=null,private $admission=null){$this->started=$this->now();$this->allowed??=static::permittedHosts();CDCA_C2_Error::need(!array_diff($this->allowed,static::permittedHosts()),'EVIDENCE_INSUFFICIENT');}
    public static function url(string $url,array $allowed): array {
        CDCA_C2_Error::need(strlen($url)<=2048&&!preg_match('/[\x00-\x20\\\\]/',$url),'EVIDENCE_INSUFFICIENT');$p=parse_url($url);
        CDCA_C2_Error::need($p&&($p['scheme']??'')==='https'&&!isset($p['user'])&&!isset($p['pass'])&&!isset($p['query'])&&!isset($p['fragment'])&&($p['port']??443)===443&&in_array($p['host']??'',$allowed,true),'EVIDENCE_INSUFFICIENT');
        if($p['host']==='api.msrc.microsoft.com'){CDCA_C2_Error::need(($p['path']??'')==='/robots.txt'||preg_match('~^/csaf/advisories/[0-9]{4}/msrc_cve-[0-9]{4}-[0-9]{4,}\.json$~D',$p['path']??'')||preg_match('~^/cvrf/v3\.0/(?:updates/CVE-[0-9]{4}-[0-9]{4,}|cvrf/[0-9]{4}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec))$~D',$p['path']??''),'EVIDENCE_INSUFFICIENT');}
        return $p;
    }
    protected function resolve(string $host): array {
        CDCA_C2_Error::need(!defined('CDCA_C2_ISOLATED_TEST')||!CDCA_C2_ISOLATED_TEST,'EVIDENCE_INSUFFICIENT');
        $code='$r=dns_get_record($argv[1],DNS_A|DNS_AAAA);echo json_encode($r?:[]);';
        $proc=proc_open([PHP_BINARY,'-r',$code,$host],[['pipe','r'],['pipe','w'],['pipe','w']],$pipes,null,['PATH'=>'/usr/bin:/bin']);CDCA_C2_Error::need(is_resource($proc),'EVIDENCE_INSUFFICIENT');fclose($pipes[0]);stream_set_blocking($pipes[1],false);stream_set_blocking($pipes[2],false);$raw='';$start=microtime(true);$exit=-1;
        try{do{$raw.=stream_get_contents($pipes[1]);stream_get_contents($pipes[2]);CDCA_C2_Error::need(strlen($raw)<65536&&microtime(true)-$start<5,'EVIDENCE_INSUFFICIENT');$state=proc_get_status($proc);if(!$state['running']){$exit=$state['exitcode'];break;}usleep(10000);}while(true);$raw.=stream_get_contents($pipes[1]);}
        finally{fclose($pipes[1]);fclose($pipes[2]);if(proc_get_status($proc)['running']){proc_terminate($proc,9);}proc_close($proc);}
        CDCA_C2_Error::need($exit===0,'EVIDENCE_INSUFFICIENT');$rows=json_decode($raw,true,16,JSON_THROW_ON_ERROR);$ips=[];foreach($rows as $r){$ips[]=$r['ip']??$r['ipv6']??'';}return $ips;
    }
    public static function publicIPs(array $ips): bool {
        if(!$ips){return false;}foreach($ips as $ip){if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE)||preg_match('/^(?:0\.|100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.|192\.0\.0\.|198\.(?:18|19)\.)/',$ip)||str_starts_with(strtolower($ip),'::ffff:')){return false;}}return true;
    }
    protected function policy(string $url): void {
        CDCA_C2_Error::need(function_exists('apply_filters')&&apply_filters('pre_http_request',false,['method'=>'GET','timeout'=>15,'redirection'=>0,'reject_unsafe_urls'=>true,'cyberdat_c2_enrichment'=>true],$url)===false,'EVIDENCE_INSUFFICIENT');
    }
    protected function send(string $url,array $p,string $ip,int $limit): array {
        CDCA_C2_Error::need(!defined('CDCA_C2_ISOLATED_TEST')||!CDCA_C2_ISOLATED_TEST,'EVIDENCE_INSUFFICIENT');
        // Honor the same pre_http_request deny policy as WordPress before direct,
        // DNS-pinned cURL. A future narrow exception is required; no bypass.
        CDCA_C2_Error::need(function_exists('apply_filters')&&apply_filters('pre_http_request',false,['method'=>'GET','timeout'=>15,'redirection'=>0,'reject_unsafe_urls'=>true,'cyberdat_c2_enrichment'=>true],$url)===false,'EVIDENCE_INSUFFICIENT');
        $body='';$headers=[];$headerBytes=0;$tooLarge=false;$curl=curl_init($url);
        curl_setopt_array($curl,[CURLOPT_PROTOCOLS_STR=>'HTTPS',CURLOPT_REDIR_PROTOCOLS_STR=>'HTTPS',CURLOPT_FOLLOWLOCATION=>false,CURLOPT_MAXREDIRS=>0,CURLOPT_PROXY=>'',CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_SSLVERSION=>CURL_SSLVERSION_TLSv1_2,CURLOPT_CONNECTTIMEOUT=>5,CURLOPT_TIMEOUT=>15,CURLOPT_RESOLVE=>[$p['host'].':443:'.(str_contains($ip,':')?'['.$ip.']':$ip)],CURLOPT_USERAGENT=>'CyberDat-C2-Evidence/2.1',CURLOPT_HTTPHEADER=>['Accept: application/json, text/html, text/plain','Accept-Encoding: identity',...$this->moreHeaders()],
            CURLOPT_WRITEFUNCTION=>static function($c,$chunk)use(&$body,&$tooLarge,$limit){if(strlen($body)+strlen($chunk)>$limit){$tooLarge=true;return 0;}$body.=$chunk;return strlen($chunk);},
            CURLOPT_HEADERFUNCTION=>static function($c,$line)use(&$headers,&$headerBytes){$headerBytes+=strlen($line);if($headerBytes>32768){return 0;}$a=explode(':',$line,2);if(count($a)===2&&in_array(strtolower(trim($a[0])),['content-type','content-encoding','location','retry-after'],true)){$key=strtolower(trim($a[0]));$value=trim($a[1]);$headers[$key]=$key==='content-encoding'&&isset($headers[$key])?$headers[$key].','.$value:$value;}return strlen($line);}
        ]);
        try{$ok=curl_exec($curl);$status=(int)curl_getinfo($curl,CURLINFO_HTTP_CODE);$errno=curl_errno($curl);}finally{curl_close($curl);}
        if($tooLarge){return ['error'=>'RESPONSE_TOO_LARGE'];}if($ok===false){return ['error'=>$errno===28?'REQUEST_TIMEOUT':'HTTP_ERROR'];}
        return ['http'=>$status,'headers'=>$headers,'body'=>$body];
    }
    /** Nothing here; the reader of the investigation feeds asks for the first part of a large feed. */
    protected function moreHeaders(): array {return [];}
    protected function provenanceValid(array $v): bool {return CDCA_C2_HTTP_Codec::provenance($v);}
    protected function now(): float {return microtime(true);}
    public function remaining(): float {return max(0,120-($this->now()-$this->started));}
    protected function wait(float $seconds): void {if($seconds>0){usleep((int)($seconds*1000000));}}
    private function request(string $url,int $limit,int $redirects=0,bool $robots=false): array {
        CDCA_C2_Error::need($redirects<=2&&$this->requests<6&&$this->remaining()>0,'EVIDENCE_INSUFFICIENT');$p=static::url($url,$this->allowed);$this->policy($url);$interval=$this->intervals[$p['host']]??5;$wait=max(0,$interval-($this->now()-$this->last));
        if($wait+20>$this->remaining()){return ['error'=>$interval>5?'ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET':'ENRICHMENT_BUDGET_EXCEEDED'];}
        if($this->admission!==null){($this->admission)();}++$this->requests;
        try{$ips=$this->resolve($p['host']);}catch(Throwable $e){return ['error'=>'DNS_ERROR'];}CDCA_C2_Error::need(self::publicIPs($ips),'EVIDENCE_INSUFFICIENT');
        $interval=$this->intervals[$p['host']]??5;$wait=max(0,$interval-($this->now()-$this->last));
        if($wait+15>$this->remaining()){return ['error'=>$interval>5?'ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET':'ENRICHMENT_BUDGET_EXCEEDED'];}
        $this->wait($wait);if($this->remaining()<15){return ['error'=>'ENRICHMENT_BUDGET_EXCEEDED'];}$this->last=$this->now();
        $sendStarted=$this->now();$r=$this->send($url,$p,$ips[0],$limit);if(isset($r['error'])){return $r;}
        CDCA_C2_Error::need(strlen($r['body'])<=$limit,'EVIDENCE_INSUFFICIENT');
        if(in_array($r['http'],[301,302,303,307,308],true)){
            $next=$r['headers']['location']??'';if(str_starts_with($next,'/')&&!str_starts_with($next,'//')){$next='https://'.$p['host'].$next;}$np=static::url($next,$this->allowed);$cross=$np['host']!==$p['host'];if($cross&&($robots||!CDCA_C2_HTTP_Codec::drupalRedirect($this->original,$url,$next))){return ['error'=>'REDIRECT_HOST_CHANGED'];}if(!$robots){$this->chain[]=['from'=>$url,'to'=>$next,'status'=>$r['http']];}if($cross){$denied=$this->robotsFor($next);if($denied!==null){return $denied;}}return $this->request($next,$limit,$redirects+1,$robots);
        }
        if($this->remaining()<=0){return ['error'=>'ENRICHMENT_BUDGET_EXCEEDED'];}
        if($robots&&$r['http']>=400&&$r['http']<500){$r['url']=$url;return $r;}
        if(!($robots?($r['http']>=200&&$r['http']<300):$r['http']===200)){$retry=$r['headers']['retry-after']??'';$delay=ctype_digit($retry)?(int)$retry:((strtotime($retry)?:time())-time());return ['error'=>'HTTP_ERROR','http'=>$r['http'],'retry_after'=>min(86400,max(0,$delay,in_array($r['http'],[429,503],true)?300:0))];}
        $deadline=microtime(true)+max(0,min(15-($this->now()-$sendStarted),$this->remaining()));$decoded=CDCA_C2_HTTP_Codec::decodeStream($r['body'],$r['headers']['content-encoding']??'identity',$limit,$r['headers']['content-type']??'',!$robots&&str_ends_with(strtolower($p['path']??''),'.gz'),$deadline);if(isset($decoded['error'])){return $decoded;}
        try{$body=stream_get_contents($decoded['stream']);}finally{fclose($decoded['stream']);}unset($decoded['stream']);if($decoded['content_encoding']==='gzip'){$r['wire_body_base64']=base64_encode($r['body']);}$r['body']=$body;$r['headers']['content-type']=$decoded['media_type'];$r['url']=$url;
        if(!$robots){$r['transport_provenance']=['policy'=>CDCA_C2_HTTP_Codec::policy()['policy'],'original_url'=>$this->original,'final_url'=>$url,'redirects'=>$this->chain]+$decoded;CDCA_C2_Error::need($this->provenanceValid($r['transport_provenance']),'SOURCE_ORIGIN_INVALID');}return $r;
    }
    private function robotsFor(string $url):?array {
        $p=static::url($url,$this->allowed);
        if(!isset($this->robots[$p['host']])){$this->robots[$p['host']]=$this->request('https://'.$p['host'].'/robots.txt',262144,0,true);}
        $plan=CDCA_C2_Robots::plan($this->robots[$p['host']],$p['path']??'/',$this->now()-$this->started,$this->now()-$this->last);if(!$plan['allowed']){return ['error'=>$plan['code'],'retry_after'=>$plan['retry_after']];}
        $retry=$this->robots[$p['host']]['headers']['retry-after']??'';if($retry!==''&&($this->robots[$p['host']]['http']??0)===429){$seconds=ctype_digit($retry)?(int)$retry:max(0,(strtotime($retry)?:time())-time());return ['error'=>'HTTP_ERROR','retry_after'=>max(300,min(86400,$seconds))];}
        $this->intervals[$p['host']]=$plan['interval'];return null;
    }
    public function fetch(string $url): array {
        CDCA_C2_Error::need((defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST)||(defined('WP_CLI')&&WP_CLI&&PHP_SAPI==='cli'&&cdca_stage()&&current_user_can('manage_options')),'WORKER_FORBIDDEN');
        $p=static::url($url,$this->allowed);if($p['host']==='msrc.microsoft.com'){return ['error'=>'link_only'];}
        if($p['host']===CDCA_C2_HTTP_Codec::policy()['drupal_redirect']['target_host']){return ['error'=>'REDIRECT_SCOPE_DENIED'];}$this->original=$url;$this->chain=[];$denied=$this->robotsFor($url);return $denied??$this->request($url,2097152);
    }
}
