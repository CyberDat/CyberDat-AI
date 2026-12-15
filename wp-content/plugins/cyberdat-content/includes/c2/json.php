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
    private static function scan(string $s,int &$p,int $depth,?string $field=null): void {
        self::skip($s,$p); $c=$s[$p]??'';
        if($field==='temperature'){
            CDCA_C2_Error::need(str_contains('-0123456789',$c),'INVALID_SCHEMA');
        }
        if ($c==='{'||$c==='[') {
            CDCA_C2_Error::need($depth<32,'INVALID_JSON'); $object=$c==='{';$end=$object?'}':']';++$p;$seen=[];
            self::skip($s,$p);if(($s[$p]??'')===$end){++$p;return;}
            do {
                self::skip($s,$p);
                if($object){$key=self::stringToken($s,$p);$index="k\0".$key;CDCA_C2_Error::need(!isset($seen[$index]),'INVALID_JSON');$seen[$index]=true;self::skip($s,$p);++$p;}
                self::scan($s,$p,$depth+1,$object?$key:null); self::skip($s,$p);$delimiter=$s[$p++]??'';
            } while($delimiter===',');
            CDCA_C2_Error::need($delimiter===$end,'INVALID_JSON');
        } elseif($c==='"') { self::stringToken($s,$p); }
        else {
            $start=$p;while(isset($s[$p])&&!str_contains(",]} \t\r\n",$s[$p])){++$p;}
            $literal=substr($s,$start,$p-$start);
            if(!in_array($literal,['true','false','null'],true)){self::numericLiteral($literal,$field);}
        }
    }
    private static function decimalParts(string $s): array {
        // Do not let PHP's float rounding turn 1.0000000000000001 into a schema-valid integer.
        CDCA_C2_Error::need((bool)preg_match('/^(-?)([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/D',$s,$m),'INVALID_JSON');
        $coefficient=ltrim($m[2].($m[3]??''),'0');if($coefficient===''){return ['', '0', 0];}
        $expText=$m[4]??'0';CDCA_C2_Error::need(strlen(ltrim($expText,'+-0'))<=5,'INVALID_JSON');
        $exp=(int)$expText-strlen($m[3]??'');$trimmed=rtrim($coefficient,'0');$exp+=strlen($coefficient)-strlen($trimmed);$coefficient=$trimmed;
        return [$m[1],$coefficient,$exp];
    }
    private static function numericLiteral(string $s,?string $field): void {
        [$sign,$coefficient,$exp]=self::decimalParts($s);
        if($field==='temperature' && $exp>=0){
            CDCA_C2_Error::need($coefficient==='0','INVALID_SCHEMA');
        }
        if($exp>=0){CDCA_C2_Error::need(strlen($coefficient)+$exp<=16,'INVALID_JSON');$integer=$coefficient.str_repeat('0',$exp);CDCA_C2_Error::need(strlen($integer)<16||strcmp($integer,'9007199254740991')<=0,'INVALID_JSON');return;}
        if($sign===''&&$exp===-1&&in_array($coefficient,['3','5','6'],true)){return;}
        // Only temperature has a continuous fractional range. The request schema
        // and provenance checks further restrict it to the scenario call.
        $value=(float)$s;
        CDCA_C2_Error::need($field==='temperature' && $sign==='' && $value>0 && $value<=0.7,'INVALID_SCHEMA');
        // Reject values rounded onto a valid temperature, including 0.70000000000000001.
        CDCA_C2_Error::need(self::decimalParts(self::fraction($value))===[$sign,$coefficient,$exp],'INVALID_SCHEMA');
    }
    private static function fraction(float $value): string {
        CDCA_C2_Error::need(is_finite($value)&&$value>0&&$value<=0.7,'INVALID_SCHEMA');
        $literal=json_encode($value,JSON_THROW_ON_ERROR);
        CDCA_C2_Error::need((float)$literal===$value,'INVALID_JSON');
        if(!str_contains($literal,'e')){return $literal;}
        // Canonical decimal form down to 1e-6, shortest scientific form below.
        [, $digits,$exp]=self::decimalParts($literal);
        $power=strlen($digits)+$exp-1;
        if($power>=-6){return '0.'.str_repeat('0',-$power-1).$digits;}
        return $digits[0].(strlen($digits)>1?'.'.substr($digits,1):'').'e'.$power;
    }
    private static function numbers(mixed &$v): void {
        if(is_float($v)||is_int($v)){CDCA_C2_Error::need(is_finite((float)$v)&&abs($v)<=9007199254740991,'INVALID_JSON');if(is_float($v)&&floor($v)===$v){$v=(int)$v;}}
        elseif(is_array($v)||is_object($v)){foreach($v as &$x){self::numbers($x);}unset($x);}
    }
    public static function canonical(mixed $v): string {return self::encode($v,null);}
    private static function encode(mixed $v,?string $field): string {
        if($v instanceof stdClass){$p=get_object_vars($v);uksort($p,static fn($a,$b)=>strcmp(mb_convert_encoding((string)$a,'UTF-16BE','UTF-8'),mb_convert_encoding((string)$b,'UTF-16BE','UTF-8')));$out=[];foreach($p as $k=>$x){$out[]=self::canonical((string)$k).':'.self::encode($x,(string)$k);}return '{'.implode(',',$out).'}';}
        if(is_array($v)){CDCA_C2_Error::need(array_is_list($v),'INVALID_JSON');return '['.implode(',',array_map([self::class,'canonical'],$v)).']';}
        if(is_float($v)){
            if(is_finite($v)&&abs($v)<=9007199254740991&&floor($v)===$v){return (string)(int)$v;}
            CDCA_C2_Error::need($field==='temperature'||in_array($v,[0.3,0.5,0.6],true),'INVALID_SCHEMA');
            return self::fraction($v);
        }
        if(is_int($v)){CDCA_C2_Error::need(abs($v)<=9007199254740991,'INVALID_JSON');}
        CDCA_C2_Error::need(is_string($v)||is_int($v)||is_bool($v)||$v===null,'INVALID_JSON');
        try{return json_encode($v,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_LINE_TERMINATORS);}
        catch(JsonException $e){throw new CDCA_C2_Error('INVALID_JSON');}
    }
    public static function hash(mixed $v): string { return hash('sha256',self::canonical($v)); }
    public static function object(array $v): stdClass { return json_decode(json_encode($v,JSON_THROW_ON_ERROR),false,32,JSON_THROW_ON_ERROR); }
}
