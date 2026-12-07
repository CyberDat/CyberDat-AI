<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

final class CDCA_C2_Config {
    public function __construct(private array $values) {
        CDCA_C2_Error::need(($values['origin']??'')==='https://staging.cyberdat.eu','CAPACITY_UNAVAILABLE');
        CDCA_C2_Error::need(is_bool($values['enabled']??null),'CAPACITY_UNAVAILABLE');
        CDCA_C2_Error::need(is_string($values['basic_user']??null)&&preg_match('/^[a-z0-9_-]{1,64}$/D',$values['basic_user'])&&$values['basic_user']!=='cyberdat_staging_admin','CAPACITY_UNAVAILABLE');
        CDCA_C2_Error::need(is_string($values['lease_secret']??null)&&preg_match('/^[a-f0-9]{64}$/D',$values['lease_secret']),'CAPACITY_UNAVAILABLE');
        $models=$values['models']??[];
        CDCA_C2_Error::need(count($models)===2&&($models[0]['name']??'')==='gemma4:31b'&&($models[1]['name']??'')==='qwen3.8:27b','CAPACITY_UNAVAILABLE');
        foreach($models as $m){CDCA_C2_Error::need(is_string($m['digest']??null)&&preg_match('/^sha256:[a-f0-9]{64}$/D',$m['digest']),'CAPACITY_UNAVAILABLE');}
    }
    public static function load(): ?self {
        if(!defined('CDCA_C2_CONFIG')){return null;}
        $p=constant('CDCA_C2_CONFIG');
        CDCA_C2_Error::need($p==='/etc/cyberdat-staging/content-c2.json'&&is_file($p)&&!is_link($p),'CAPACITY_UNAVAILABLE');
        $st=stat($p);$parent=stat(dirname($p));
        CDCA_C2_Error::need($st['uid']===0&&($st['mode']&0777)===0640&&$parent['uid']===0&&($parent['mode']&0022)===0,'CAPACITY_UNAVAILABLE');
        $v=json_decode(file_get_contents($p),true,16,JSON_THROW_ON_ERROR);
        return new self($v);
    }
    public function enabled(): bool {return $this->values['enabled'];}
    public function origin(): string {return $this->values['origin'];}
    public function basicUser(): string {return $this->values['basic_user'];}
    public function models(): array {
        $out=[];foreach($this->values['models'] as $i=>$m){$out[]=CDCA_C2_JSON::object(['name'=>$m['name'],'digest'=>$m['digest'],'priority'=>$i+1]);}return $out;
    }
    public function vendorHosts(): array {
        $hosts=$this->values['vendor_hosts']??CDCA_C2_Vendor::hosts();
        CDCA_C2_Error::need(is_array($hosts)&&!array_diff($hosts,CDCA_C2_Vendor::hosts()),'CAPACITY_UNAVAILABLE');return $hosts;
    }
    public function seal(string $payload): string {return hash_hmac('sha256',"C2-VENDOR-ENRICHMENT/1\0".$payload,hex2bin($this->values['lease_secret']));}
    public function verifySeal(string $payload,string $seal): bool {return preg_match('/^[a-f0-9]{64}$/D',$seal)===1&&hash_equals($this->seal($payload),$seal);}
    public function leaseToken(string $worker,int $job,string $lease,int $attempt,string $claim): string {
        return hash_hmac('sha256',implode(':',[$worker,$job,$lease,$attempt,$claim]),hex2bin($this->values['lease_secret']));
    }
}
