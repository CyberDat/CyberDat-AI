<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

/** C2-only REP access-result policy; no change to the legacy enrichment client. */
final class CDCA_C2_Robots {
    private static function denied(string $code,int $retry=0): array {return ['allowed'=>false,'code'=>$code,'wait'=>0,'interval'=>5,'retry_after'=>$retry];}
    public static function plan(array $response,string $path,float $elapsed,float $sinceLast): array {
        $status=$response['http']??null;$error=$response['error']??null;$body=$response['body']??'';
        if($error!==null&&!(is_int($status)&&$status>=400&&$status<500&&$error==='HTTP_ERROR')){return self::denied('ROBOTS_UNREACHABLE',max(300,(int)($response['retry_after']??0)));}
        if(is_int($status)&&$status>=400&&$status<500){$parsed=['allowed'=>true,'delay'=>0];}
        elseif(is_int($status)&&$status>=200&&$status<300){$parsed=self::rules($body,$path);}
        else{return self::denied('ROBOTS_UNREACHABLE',max(300,(int)($response['retry_after']??0)));}
        if(!$parsed['allowed']){return self::denied($parsed['code']??'ROBOTS_DENIED');}
        $delay=$parsed['delay'];$interval=max(5,$delay);$wait=max(0,$interval-$sinceLast);
        if($elapsed+$wait+20>120){return self::denied($delay>5?'ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET':'ENRICHMENT_BUDGET_EXCEEDED');}
        return ['allowed'=>true,'code'=>'OK','wait'=>$wait,'interval'=>$interval,'retry_after'=>0];
    }
    private static function rules(string $body,string $path): array {
        if(strlen($body)>262144||!mb_check_encoding($body,'UTF-8')){return ['allowed'=>false,'code'=>'ROBOTS_UNREACHABLE'];}
        $groups=[];$agents=[];$rules=[];$started=false;
        $flush=static function()use(&$groups,&$agents,&$rules){if($agents){$groups[]=['agents'=>$agents,'rules'=>$rules];}$agents=[];$rules=[];};
        foreach(preg_split('/\r\n|\r|\n/',$body) as $line){$line=trim(explode('#',$line,2)[0]);if(!str_contains($line,':')){continue;}[$key,$value]=array_map('trim',explode(':',$line,2));$key=strtolower($key);
            if($key==='user-agent'){if($started){$flush();$started=false;}$agents[]=strtolower($value);}
            elseif($agents&&in_array($key,['allow','disallow','crawl-delay'],true)){$rules[]=[$key,$value];$started=true;}
        }$flush();$chosen=[];$specific=false;
        foreach($groups as $g){if(in_array('cyberdat-c2-evidence',$g['agents'],true)){if(!$specific){$chosen=[];}$specific=true;$chosen=array_merge($chosen,$g['rules']);}elseif(!$specific&&in_array('*',$g['agents'],true)){$chosen=array_merge($chosen,$g['rules']);}}
        $best=-1;$allow=true;$delay=0;$badDelay=false;
        foreach($chosen as [$kind,$value]){
            if($kind==='crawl-delay'){if(!preg_match('/^(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)$/D',$value)||!is_finite((float)$value)){$badDelay=true;}else{$delay=max($delay,(float)$value);}continue;}
            if($value===''){continue;}$pattern=preg_quote($value,'~');$pattern=str_replace('\\*','.*',$pattern);if(str_ends_with($value,'$')){$pattern=substr($pattern,0,-2).'$';}
            if(preg_match('~^'.$pattern.'~',$path)){$length=strlen(str_replace(['*','$'],'',$value));if($length>$best||($length===$best&&$kind==='allow')){$best=$length;$allow=$kind==='allow';}}
        }
        if(!$allow){return ['allowed'=>false,'code'=>'ROBOTS_DENIED'];}if($badDelay){return ['allowed'=>false,'code'=>'ROBOTS_INVALID_CRAWL_DELAY'];}return ['allowed'=>true,'delay'=>$delay];
    }
}
