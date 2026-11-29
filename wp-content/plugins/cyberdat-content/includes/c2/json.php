<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

final class CDCA_C2_JSON {
    public static function decode(string $raw,int $limit=65000): mixed {
        CDCA_C2_Error::need(strlen($raw)<=$limit,'REQUEST_TOO_LARGE');
        CDCA_C2_Error::need(!str_starts_with($raw,"\xEF\xBB\xBF"),'INVALID_JSON');
        try { $v=json_decode($raw,false,33,JSON_THROW_ON_ERROR); }
        catch (JsonException $e) { throw new CDCA_C2_Error('INVALID_JSON'); }
        $p=0; self::scan($raw,$p,0); self::numbers($v);
        return $v;
    }
    private static function skip(string $s,int &$p): void { while(isset($s[$p])&&str_contains(" \t\r\n",$s[$p])) { ++$p; } }
    private static function stringToken(string $s,int &$p): string {
        $start=$p++;
        while(isset($s[$p])) {
            if ($s[$p]==='\\') { $p+=2; continue; }
            if ($s[$p++]==='"') { return json_decode(substr($s,$start,$p-$start),true,32,JSON_THROW_ON_ERROR); }
        }
        throw new CDCA_C2_Error('INVALID_JSON');
    }
    private static function scan(string $s,int &$p,int $depth): void {
        self::skip($s,$p); $c=$s[$p]??'';
        if ($c==='{'||$c==='[') {
            CDCA_C2_Error::need($depth<32,'INVALID_JSON'); $object=$c==='{';$end=$object?'}':']';++$p;$seen=[];
            self::skip($s,$p);if(($s[$p]??'')===$end){++$p;return;}
            do {
                self::skip($s,$p);
                if($object){$key=self::stringToken($s,$p);$index="k\0".$key;CDCA_C2_Error::need(!isset($seen[$index]),'INVALID_JSON');$seen[$index]=true;self::skip($s,$p);++$p;}
                self::scan($s,$p,$depth+1); self::skip($s,$p);$delimiter=$s[$p++]??'';
            } while($delimiter===',');
            CDCA_C2_Error::need($delimiter===$end,'INVALID_JSON');
        } elseif($c==='"') { self::stringToken($s,$p); }
        else {
            $start=$p;while(isset($s[$p])&&!str_contains(",]} \t\r\n",$s[$p])){++$p;}
            $literal=substr($s,$start,$p-$start);
            if(!in_array($literal,['true','false','null'],true)){self::numericLiteral($literal);}
        }
    }
    private static function numericLiteral(string $s): void {
        // Do not let PHP's float rounding turn 1.0000000000000001 into a schema-valid integer.
        CDCA_C2_Error::need((bool)preg_match('/^(-?)([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/D',$s,$m),'INVALID_JSON');
        $coefficient=ltrim($m[2].($m[3]??''),'0');if($coefficient===''){return;}
        $expText=$m[4]??'0';CDCA_C2_Error::need(strlen(ltrim($expText,'+-0'))<=5,'INVALID_JSON');
        $exp=(int)$expText-strlen($m[3]??'');$trimmed=rtrim($coefficient,'0');$exp+=strlen($coefficient)-strlen($trimmed);$coefficient=$trimmed;
        if($exp>=0){CDCA_C2_Error::need(strlen($coefficient)+$exp<=16,'INVALID_JSON');$integer=$coefficient.str_repeat('0',$exp);CDCA_C2_Error::need(strlen($integer)<16||strcmp($integer,'9007199254740991')<=0,'INVALID_JSON');return;}
        CDCA_C2_Error::need($m[1]===''&&$exp===-1&&in_array($coefficient,['3','5','6'],true),'INVALID_SCHEMA');
    }
    private static function numbers(mixed &$v): void {
        if(is_float($v)||is_int($v)){CDCA_C2_Error::need(is_finite((float)$v)&&abs($v)<=9007199254740991,'INVALID_JSON');if(is_float($v)&&floor($v)===$v){$v=(int)$v;}}
        elseif(is_array($v)||is_object($v)){foreach($v as &$x){self::numbers($x);}unset($x);}
    }
    public static function canonical(mixed $v): string {
        if($v instanceof stdClass){$p=get_object_vars($v);uksort($p,static fn($a,$b)=>strcmp(mb_convert_encoding((string)$a,'UTF-16BE','UTF-8'),mb_convert_encoding((string)$b,'UTF-16BE','UTF-8')));$out=[];foreach($p as $k=>$x){$out[]=self::canonical((string)$k).':'.self::canonical($x);}return '{'.implode(',',$out).'}';}
        if(is_array($v)){CDCA_C2_Error::need(array_is_list($v),'INVALID_JSON');return '['.implode(',',array_map([self::class,'canonical'],$v)).']';}
        if(is_float($v)){
            if(is_finite($v)&&abs($v)<=9007199254740991&&floor($v)===$v){return (string)(int)$v;}
            // Every fractional JSON number admitted by this contract is one of these exact temperatures.
            CDCA_C2_Error::need(in_array($v,[0.3,0.5,0.6],true),'INVALID_SCHEMA');return (string)$v;
        }
        if(is_int($v)){CDCA_C2_Error::need(abs($v)<=9007199254740991,'INVALID_JSON');}
        CDCA_C2_Error::need(is_string($v)||is_int($v)||is_bool($v)||$v===null,'INVALID_JSON');
        try{return json_encode($v,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_LINE_TERMINATORS);}
        catch(JsonException $e){throw new CDCA_C2_Error('INVALID_JSON');}
    }
    public static function hash(mixed $v): string { return hash('sha256',self::canonical($v)); }
    public static function object(array $v): stdClass { return json_decode(json_encode($v,JSON_THROW_ON_ERROR),false,32,JSON_THROW_ON_ERROR); }
}
