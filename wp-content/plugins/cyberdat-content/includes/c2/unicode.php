<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

final class CDCA_C2_Unicode {
    private static ?array $ranges=null;
    public static function chars(string $s): array {
        CDCA_C2_Error::need(mb_check_encoding($s,'UTF-8'),'UNSUPPORTED_FACT_FORMAT');
        return preg_split('//u',$s,-1,PREG_SPLIT_NO_EMPTY)?:[];
    }
    public static function category(string $c): string {
        if(self::$ranges===null){$v=json_decode(file_get_contents(__DIR__.'/data/unicode-15.1.json'),true,32,JSON_THROW_ON_ERROR);CDCA_C2_Error::need($v['version']==='15.1.0','CAPACITY_UNAVAILABLE');self::$ranges=$v['ranges'];}
        $n=IntlChar::ord($c);$lo=0;$hi=count(self::$ranges)-1;
        while($lo<=$hi){$m=intdiv($lo+$hi,2);[$a,$b,$cat]=self::$ranges[$m];if($n<$a){$hi=$m-1;}elseif($n>$b){$lo=$m+1;}else{return $cat;}}
        return 'Cn';
    }
    public static function word(string $c): bool {return $c==='_'||in_array(self::category($c)[0],['L','M','N'],true);}
    public static function fold(string $s): string {return strtr($s,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz');}
    public static function normalize(string $s): string {
        CDCA_C2_Error::need(version_compare(INTL_ICU_VERSION,'74.1','>='),'CAPACITY_UNAVAILABLE');
        foreach(self::chars($s) as $c){CDCA_C2_Error::need(!in_array(self::category($c),['Cn','Cs'],true),'UNSUPPORTED_FACT_FORMAT');}
        $v=Normalizer::normalize($s,Normalizer::FORM_C);CDCA_C2_Error::need(is_string($v),'UNSUPPORTED_FACT_FORMAT');
        return $v;
    }
    public static function comparison(string $raw): array {
        $cs=self::chars($raw);$out=[];$map=[];$n=count($cs);
        for($i=0;$i<$n;){
            $start=$i;$part=$cs[$i++];$cp=IntlChar::ord($part);
            // Include canonically composable Hangul L/V/T starters as well as combining marks.
            if($cp>=0x1100&&$cp<=0x1112&&isset($cs[$i])&&IntlChar::ord($cs[$i])>=0x1161&&IntlChar::ord($cs[$i])<=0x1175){$part.=$cs[$i++];if(isset($cs[$i])&&IntlChar::ord($cs[$i])>=0x11A8&&IntlChar::ord($cs[$i])<=0x11C2){$part.=$cs[$i++];}}
            if($cp>=0xAC00&&$cp<=0xD7A3&&($cp-0xAC00)%28===0&&isset($cs[$i])&&IntlChar::ord($cs[$i])>=0x11A8&&IntlChar::ord($cs[$i])<=0x11C2){$part.=$cs[$i++];}
            while($i<$n&&self::category($cs[$i])[0]==='M'){$part.=$cs[$i++];}
            foreach(self::chars(self::normalize($part)) as $c){
                if(str_contains(" \t\r\n",$c)){$c=' ';if($out&&end($out)===' '){$map[count($map)-1][1]=$i;continue;}}
                $out[]=$c;$map[]=[$start,$i];
            }
        }
        return [implode('',$out),$map];
    }
    public static function alias(string $s): string {return self::fold(trim(preg_replace('/[ \t\r\n]+/',' ',self::normalize($s))));}
    public static function assertText(string $s): void {
        foreach(self::chars($s) as $c){$cat=self::category($c);CDCA_C2_Error::need(!in_array($cat,['Cn','Cs','Co','Cf'],true)&&($cat!=='Cc'||$c==="\n"||$c==="\t"),'UNSUPPORTED_FACT_FORMAT');}
        CDCA_C2_Error::need(!preg_match('~<\s*[a-z/!]|https?://|\[[^\]]*\]\(|```|["“”]~iu',$s),'ACTIVE_CONTENT');
    }
}
