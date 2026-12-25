<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

final class CDCA_C2_Facts {
    private static bool $vendorBuildGrammar=false;
    /** Protocol 2.5/facts14 only. Nested calls restore the prior policy even after rejection. */
    public static function groupScope(callable $run):mixed {$old=self::$vendorBuildGrammar;self::$vendorBuildGrammar=true;try{return $run();}finally{self::$vendorBuildGrammar=$old;}}
    private array $caps;
    private bool $collect=false;
    private array $failures=[];
    private function failure(int $offset,CDCA_C2_Error $e): void {if(!$this->collect){throw $e;}$this->failures[]=[$offset,$e->getMessage()];}
    private function firstFailure(): void {if(!$this->failures){return;}usort($this->failures,static fn($a,$b)=>$a[0]<=>$b[0]?:strcmp($a[1],$b[1]));throw new CDCA_C2_Error($this->failures[0][1]);}
    private bool $storyMode=false;
    public function forStory(): self {$copy=clone $this;$copy->storyMode=true;return $copy;}
    private const MARKERS=['named','called','vendor','company','product','researcher'];
    private const ONES=['zero','one','two','three','four','five','six','seven','eight','nine','ten','eleven','twelve','thirteen','fourteen','fifteen','sixteen','seventeen','eighteen','nineteen'];
    private const TENS=['twenty'=>20,'thirty'=>30,'forty'=>40,'fifty'=>50,'sixty'=>60,'seventy'=>70,'eighty'=>80,'ninety'=>90];
    private const ORD=['first','second','third','fourth','fifth','sixth','seventh','eighth','ninth','tenth','eleventh','twelfth','thirteenth','fourteenth','fifteenth','sixteenth','seventeenth','eighteenth','nineteenth'];
    private const ORD_TENS=['twentieth'=>20,'thirtieth'=>30,'fortieth'=>40,'fiftieth'=>50,'sixtieth'=>60,'seventieth'=>70,'eightieth'=>80,'ninetieth'=>90];
    private const MONTHS=['january','february','march','april','may','june','july','august','september','october','november','december'];
    public function __construct(array $caps){$this->caps=$caps;}
    private static function need(bool $ok,string $code='UNSUPPORTED_FACT_FORMAT'): void {CDCA_C2_Error::need($ok,$code);}
    private static function fail(string $code='UNSUPPORTED_FACT_FORMAT'): never {throw new CDCA_C2_Error($code);}
    private static function fold(string $s): string {return CDCA_C2_Unicode::fold($s);}
    private static function norm(string $s): string {return trim(CDCA_C2_Unicode::comparison($s)[0]);}
    private static function wordBoundary(array $cs,int $a,int $b): bool {return ($a===0||!CDCA_C2_Unicode::word($cs[$a-1]))&&($b===count($cs)||!CDCA_C2_Unicode::word($cs[$b]));}
    private static function initial(string $w): bool {return in_array(CDCA_C2_Unicode::category(mb_substr($w,0,1)),['Lu','Lt'],true);}
    private static function internal(string $w): bool {foreach(array_slice(CDCA_C2_Unicode::chars($w),1) as $c){if(in_array(CDCA_C2_Unicode::category($c),['Lu','Lt'],true)){return true;}}return false;}
    private static function whitespace(string $s): bool {if($s===''){return false;}foreach(CDCA_C2_Unicode::chars($s) as $c){if(!str_contains(" \t\r\n",$c)&&CDCA_C2_Unicode::category($c)[0]!=='Z'){return false;}}return true;}
    private static function tokens(string $s): array {
        $cs=CDCA_C2_Unicode::chars($s);$ts=[];$n=count($cs);
        for($i=0;$i<$n;){
            if(CDCA_C2_Unicode::category($cs[$i])[0]==='L'||($cs[$i]==='@'&&isset($cs[$i+1])&&CDCA_C2_Unicode::word($cs[$i+1]))){$a=$i++;while($i<$n&&CDCA_C2_Unicode::word($cs[$i])){++$i;}$ts[]=[$a,$i,implode('',array_slice($cs,$a,$i-$a))];}
            else{++$i;}
        }return $ts;
    }
    public static function canonical(string $kind,string $value): string {
        return match($kind){'number'=>self::number($value),'date'=>self::date($value),'version'=>self::version($value),'cve'=>self::cve($value),'cwe'=>self::cwe($value),'name'=>CDCA_C2_Unicode::alias($value),default=>self::fail()};
    }
    private static function small(array $ts): int {
        if(count($ts)===1&&($n=array_search($ts[0],self::ONES,true))!==false){return $n;}
        if(count($ts)===1&&isset(self::TENS[$ts[0]])){return self::TENS[$ts[0]];}
        if(count($ts)===2&&isset(self::TENS[$ts[0]])&&($n=array_search($ts[1],self::ONES,true))!==false&&$n>=1&&$n<=9){return self::TENS[$ts[0]]+$n;}
        self::fail();
    }
    private static function group(array $ts): int {
        if(count($ts)>=2&&($n=array_search($ts[0],self::ONES,true))!==false&&$n>=1&&$n<=9&&$ts[1]==='hundred'){$rest=array_slice($ts,2);if(($rest[0]??'')==='and'){$rest=array_slice($rest,1);self::need((bool)$rest);}return $n*100+($rest?self::small($rest):0);}
        return self::small($ts);
    }
    private static function wordsNumber(string $s): string {
        $ts=explode(' ',str_replace('-',' ',self::fold($s)));
        if(count($ts)===1&&($n=array_search($ts[0],self::ORD,true))!==false){return (string)($n+1);}
        if(count($ts)===1&&isset(self::ORD_TENS[$ts[0]])){return (string)self::ORD_TENS[$ts[0]];}
        $total=0;$last=1000000000000;$group=[];$scales=['billion'=>1000000000,'million'=>1000000,'thousand'=>1000];
        foreach($ts as $w){if(isset($scales[$w])){$scale=$scales[$w];self::need($scale<$last&&(bool)$group);$n=self::group($group);self::need($n>=1&&$n<=999);$total+=$n*$scale;$last=$scale;$group=[];}else{$group[]=$w;}}
        if($group){$total+=self::group($group);}self::need($total<=999999999999);return (string)$total;
    }
    public static function number(string $raw): string {
        $s=self::norm($raw);$unit='scalar';
        if(preg_match('/^([$€£])\s*(.+)$/u',$s,$m)){$unit=['$'=>'USD','€'=>'EUR','£'=>'GBP'][$m[1]];$s=$m[2];}
        elseif(preg_match('/^(USD|EUR|GBP) (.+)$/',$s,$m)){$unit=$m[1];$s=$m[2];}
        if(preg_match('/^(.+?)(?: +(percent|USD|EUR|GBP|milliseconds?|ms|seconds?|s|minutes?|hours?|bytes?|KB|MB|GB)| *(%))$/u',$s,$m)){
            self::need($unit==='scalar');$s=trim($m[1]);$u=($m[2]??'')!==''?$m[2]:$m[3];
            $unit=match(true){in_array($u,['%','percent'],true)=>'percent',str_starts_with($u,'millisecond')||$u==='ms'=>'ms',str_starts_with($u,'second')||$u==='s'=>'s',str_starts_with($u,'minute')=>'min',str_starts_with($u,'hour')=>'h',str_starts_with($u,'byte')=>'B',default=>$u};
        }
        if(preg_match('/^([+-]?)(0|[1-9][0-9]*|[1-9][0-9]{0,2}(?:,[0-9]{3})+)(?:\.([0-9]+))?$/D',$s,$m)){
            $int=str_replace(',','',$m[2]);$fraction=rtrim($m[3]??'','0');self::need(strlen($int)+strlen($m[3]??'')<=30);
            $v=$int.($fraction!==''?'.'.$fraction:'');if($m[1]==='-'&&($int!=='0'||$fraction!=='')){$v='-'.$v;}
        } elseif(preg_match('/^([0-9]+)(st|nd|rd|th)$/D',self::fold($s),$m)){
            self::need(strlen($m[1])<=12&&($m[1]==='0'||$m[1][0]!=='0'));$n=(int)$m[1];self::need($m[2]===self::ordinalSuffix($n));$v=(string)$n;
        }else{$sign='';if(str_starts_with($s,'-')||str_starts_with($s,'+')){$sign=$s[0]==='-'?'-':'';$s=substr($s,1);}$v=self::wordsNumber($s);if($v!=='0'){$v=$sign.$v;}}
        return $v.'|'.$unit;
    }
    private static function ordinalSuffix(int $n): string {return in_array($n%100,[11,12,13],true)?'th':([1=>'st',2=>'nd',3=>'rd'][$n%10]??'th');}
    public static function date(string $raw): string {
        $s=self::fold(self::norm($raw));
        if(preg_match('/^[0-9]{4}$/D',$s)){self::need((int)$s>=1500&&(int)$s<=2999);return 'year:'.$s;}
        if(preg_match('/^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:t([0-9]{2}):([0-9]{2}):([0-9]{2})z)?$/D',$s,$m)){
            self::need(checkdate((int)$m[2],(int)$m[3],(int)$m[1]));
            if(isset($m[4])){self::need((int)$m[4]<24&&(int)$m[5]<60&&(int)$m[6]<60);return substr($s,0,10).'T'.$m[4].':'.$m[5].':'.$m[6].'Z';}return $s;
        }
        if(preg_match('/^([a-z]+)\.? ([0-9]{1,2})(st|nd|rd|th)?[,]? ([0-9]{4})$/D',$s,$m)){[$month,$day,$suffix,$year]=[$m[1],(int)$m[2],$m[3],(int)$m[4]];}
        elseif(preg_match('/^([0-9]{1,2})(st|nd|rd|th)? ([a-z]+)\.? ([0-9]{4})$/D',$s,$m)){[$month,$day,$suffix,$year]=[$m[3],(int)$m[1],$m[2],(int)$m[4]];}
        else{self::fail();}
        $months=[];foreach(self::MONTHS as $i=>$n){$months[$n]=$i+1;$months[substr($n,0,3)]=$i+1;}
        self::need(isset($months[$month])&&($suffix===''||$suffix===self::ordinalSuffix($day))&&checkdate($months[$month],$day,$year));
        return sprintf('%04d-%02d-%02d',$year,$months[$month],$day);
    }
    public static function version(string $raw): string {
        self::need((bool)preg_match('/^[vV]?([0-9]+(?:\.[0-9]+){1,5})([-+][A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$/D',self::norm($raw),$m));$parts=explode('.',$m[1]);
        $grammar=self::$vendorBuildGrammar?CDCA_C2_Limits::policy()['protocols']['2.5']['version_grammar']:null;/* RI.2026.07: year and month */$year=$grammar!==null&&count($parts)===2&&preg_match('/'.$grammar['calendar_year'].'/D',$parts[0])===1&&$parts[1]!=='00';foreach($parts as $i=>$p){$padded=$grammar!==null&&(count($parts)>=$grammar['minimum_components']||$year)&&$i===count($parts)-1;$stamp=$grammar!==null&&preg_match('/'.$grammar['date_component'].'/D',$p)===1;self::need((strlen($p)<=6||$stamp)&&($p==='0'||$p[0]!=='0'||$padded)&&((int)$p<=999999||$stamp));}
        while(count($parts)>2&&end($parts)==='0'){array_pop($parts);}return implode('.',$parts).($m[2]??'');
    }
    public static function cve(string $s): string {self::need((bool)preg_match('/^cve-[0-9]{4}-[0-9]{4,}$/D',self::fold($s)));return strtoupper($s);}
    public static function cwe(string $s): string {self::need((bool)preg_match('/^cwe-[0-9]+$/D',self::fold($s)));return strtoupper($s);}
    private static function compatible(array $ledger,string $kind,string $canonical): array {
        $ids=[];foreach($ledger as $f){if($f->kind===$kind&&$f->canonical===$canonical){$ids[]=$f->id;}}sort($ids,SORT_STRING);return $ids;
    }
    private static function matchAt(string $s,int $offset,array $aliases,array $cs,?int $end=null): ?array {
        foreach($aliases as [$a,$ids]){$z=$offset+mb_strlen($a);if(($end===null||$end===$z)&&mb_substr(self::fold($s),$offset,mb_strlen($a))===$a&&self::wordBoundary($cs,$offset,$z)){return [$z,$ids];}}return null;
    }
    private function names(string $s,array $ledger,array $protected): array {
        $ts=self::tokens($s);$cs=CDCA_C2_Unicode::chars($s);$aliases=[];
        foreach($ledger as $f){if($f->kind==='name'){foreach($f->aliases as $a){$key=CDCA_C2_Unicode::alias($a);$aliases[$key]=array_values(array_unique(array_merge($aliases[$key]??[],self::compatible($ledger,'name',$f->canonical))));}}}
        $as=[];foreach($aliases as $a=>$ids){sort($ids,SORT_STRING);$as[]=[$a,$ids];}usort($as,static fn($a,$b)=>mb_strlen($b[0])<=>mb_strlen($a[0])?:strcmp($a[1][0],$b[1][0]));
        $covered=static function($a,$b)use($protected){foreach($protected as $p){if($p[0]<=$a&&$b<=$p[1]){return true;}}return false;};$out=[];
        for($i=0;$i<count($ts);){[$a,$b,$w]=$ts[$i];try{if($covered($a,$b)){++$i;continue;}
            $marked=$i>0&&(!$this->storyMode||self::fold($ts[$i-1][2])!=='vendor')&&in_array(self::fold($ts[$i-1][2]),self::MARKERS,true)&&self::whitespace(mb_substr($s,$ts[$i-1][1],$a-$ts[$i-1][1]));
            $hit=self::matchAt($s,$a,$as,$cs);
            // Policy 4: a complete ledger alias wins BEFORE fallback chain/caps logic.
            if($hit!==null){
                $j=$i+1;while($j<count($ts)&&$ts[$j][0]<$hit[0]){++$j;}
                $k=$j;
                if($k<count($ts)&&self::whitespace(mb_substr($s,$hit[0],$ts[$k][0]-$hit[0]))){
                    if(in_array(self::fold($ts[$k][2]),['of','the','and'],true)){
                        ++$k;if($k>=count($ts)||!self::whitespace(mb_substr($s,$ts[$k-1][1],$ts[$k][0]-$ts[$k-1][1]))){$k=count($ts);}
                    }
                    if($k<count($ts)){
                        $nextHit=self::matchAt($s,$ts[$k][0],$as,$cs);
                        self::need($nextHit===null&&!(self::initial($ts[$k][2])&&!in_array($ts[$k][2],$this->caps,true)),'UNKNOWN_NAME');
                    }
                }
                $out[]=[$a,$hit[0],'name',$hit[1]];$i=$j;continue;
            }
            $articlePrefix=mb_substr($s,0,$a);$articleStart=trim($articlePrefix)===''||(bool)preg_match('/[.!?] +$/D',$articlePrefix);
            if($w==='The'&&$articleStart&&!$marked&&$hit===null&&isset($ts[$i+1])){[$na,$nb,$nw]=$ts[$i+1];$gap=mb_substr($s,$b,$na-$b);if($gap!==''&&trim($gap,' ')===''&&self::initial($nw)&&!in_array($nw,$this->caps,true)){++$i;continue;}}
            if(in_array($w,$this->caps,true)&&!$marked&&$hit===null){++$i;continue;}
            $end=$b;$j=$i+1;$count=1;
            if(self::initial($w)&&!in_array($w,$this->caps,true)){
                $k=$i+1;while($k<count($ts)&&self::whitespace(mb_substr($s,$ts[$k-1][1],$ts[$k][0]-$ts[$k-1][1]))){
                    $connector=in_array(self::fold($ts[$k][2]),['of','the','and'],true);$next=$connector?$k+1:$k;
                    if($next>=count($ts)||($connector&&!self::whitespace(mb_substr($s,$ts[$k][1],$ts[$next][0]-$ts[$k][1])))){break;}
                    $nw=$ts[$next][2];if(!self::initial($nw)||in_array($nw,$this->caps,true)||$covered($ts[$next][0],$ts[$next][1])){break;}
                    ++$count;$end=$ts[$next][1];$j=$next+1;$k=$j;
                }
            }
            if($count>=2){$whole=self::matchAt($s,$a,$as,$cs,$end);self::need($whole!==null,'UNKNOWN_NAME');$out[]=[$a,$end,'name',$whole[1]];$i=$j;continue;}
            $prefix=mb_substr($s,0,$a);$start=trim($prefix)===''||(bool)preg_match('/[.!?] +$/D',$prefix);
            if($marked||str_starts_with($w,'@')||self::internal($w)||(self::initial($w)&&!$start)){self::fail('UNKNOWN_NAME');}
            $letters=[];foreach(CDCA_C2_Unicode::chars($w) as $c){$cat=CDCA_C2_Unicode::category($c);if($cat[0]==='L'){$letters[]=$cat;}elseif($cat[0]!=='M'&&!($this->storyMode&&$c==='_')){/* "mod_rewrite": names of variables are refused by the story rules, not here */self::fail();}}
            $lower=$letters&&count(array_filter($letters,static fn($x)=>$x!=='Ll'))===0;
            self::need($lower||(self::initial($w)&&$start&&!self::internal($w)));++$i;
            }catch(CDCA_C2_Error $e){$this->failure($a,$e);++$i;}
        }return $out;
    }
    private function numerical(string $s,array $ledger,bool $discover=false): array {
        $fold=self::fold($s);$cs=CDCA_C2_Unicode::chars($s);$candidates=[];
        if(!$discover){preg_match_all('/\b(?:today|yesterday|tomorrow|last week|next month|several|millions|half|quarter|dozen)\b/u',$fold,$relative,PREG_OFFSET_CAPTURE);foreach($relative[0] as [$value,$byte]){$this->failure(mb_strlen(substr($s,0,$byte)),new CDCA_C2_Error('UNSUPPORTED_FACT_FORMAT'));}}
        $month='(?:january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|oct|nov|dec)';
        $patterns=[
            ['cve','cve-[0-9]{4}-[0-9]{4,}'],
            ['cwe','cwe-[0-9]+'],
            ['date','[0-9]{4}-[0-9]{2}-[0-9]{2}(?:t[0-9]{2}:[0-9]{2}:[0-9]{2}z)?'],
            ['date',$month.'\.? [0-9]{1,2}(?:st|nd|rd|th)?,? [0-9]{4}'],
            ['date','[0-9]{1,2}(?:st|nd|rd|th)? '.$month.'\.? [0-9]{4}'],
            ['dot','v?[0-9]+(?:\.[0-9]+)+(?:[-+][a-z0-9]+(?:[.-][a-z0-9]+)*)?'],
            ['number','(?:[$€£]|(?:usd|eur|gbp) )?[+-]?(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.[0-9]+)?(?:%| (?:percent|usd|eur|gbp|milliseconds?|ms|seconds?|s|minutes?|hours?|bytes?|kb|mb|gb)(?=$|[^\p{L}\p{M}\p{N}_]))?'],
        ];
        foreach($patterns as $rank=>[$kind,$pattern]){preg_match_all('~'.$pattern.'~u',$fold,$ms,PREG_OFFSET_CAPTURE);foreach($ms[0] as [$raw,$byte]){$a=mb_strlen(substr($s,0,$byte));$b=$a+mb_strlen($raw);if(self::wordBoundary($cs,$a,$b)&&!($a>0&&$cs[$a-1]==='@')){$candidates[]=[$a,$b,$kind,mb_substr($s,$a,$b-$a),$rank];}}}
        usort($candidates,static fn($a,$b)=>$a[0]<=>$b[0]?:($b[1]-$b[0])<=>($a[1]-$a[0])?:$a[4]<=>$b[4]);$out=[];$end=-1;
        foreach($candidates as [$a,$b,$kind,$raw]){
            if($a<$end){continue;}
            try{if($kind==='dot'){
                $prefix=self::fold(mb_substr($s,0,$a));$cue=(bool)preg_match('/\b(?:version|release) +$/D',$prefix);$numberCue=(bool)preg_match('/\bcvss +$/D',$prefix);
                $kind=$cue||str_starts_with(self::fold($raw),'v')||substr_count($raw,'.')>1?'version':'number';
                if(!$cue&&!$numberCue&&substr_count($raw,'.')===1){$available=[];foreach(['number','version'] as $k){try{if(self::compatible($ledger,$k,self::canonical($k,$raw))){$available[]=$k;}}catch(CDCA_C2_Error $e){}}self::need(count($available)<=1&&(!$discover||count($available)===1),'FACT_AMBIGUOUS');if($available){$kind=$available[0];}}
            }
            if($kind==='number'&&preg_match('/^[0-9]{4}$/D',$raw)&&(int)$raw>=1500&&(int)$raw<=2999){$kind='date';}
            $value=self::canonical($kind,$raw);$ids=self::compatible($ledger,$kind,$value);self::need($discover||(bool)$ids,'FACT_NOT_IN_EVIDENCE');$out[]=[$a,$b,$kind,$ids,$value];$end=$b;
            }catch(CDCA_C2_Error $e){$this->failure($a,$e);$out[]=[$a,$b,$kind,[],null];$end=$b;}
        }
        $numWords=array_merge(self::ONES,array_keys(self::TENS),self::ORD,array_keys(self::ORD_TENS),['hundred','thousand','million','billion']);$ts=self::tokens($s);
        for($i=0;$i<count($ts);){[$a,$b,$word]=$ts[$i];$j=$i+1;try{$covered=false;foreach($out as $p){if($p[0]<=$a&&$a<$p[1]){$covered=true;break;}}
            if($covered||!in_array(self::fold($word),$numWords,true)){++$i;continue;}$z=$b;$j=$i+1;
            while($j<count($ts)){$gap=mb_substr($s,$ts[$j-1][1],$ts[$j][0]-$ts[$j-1][1]);$w=self::fold($ts[$j][2]);if(!self::whitespace($gap)&&$gap!=='-'){break;}if($w==='second'){break;}if($w==='and'){if(!isset($ts[$j+1])||!in_array(self::fold($ts[$j+1][2]),$numWords,true)){break;}}elseif(!in_array($w,$numWords,true)){break;}$z=$ts[$j][1];++$j;}
            if(isset($ts[$j])&&$ts[$j][2]==='percent'&&self::whitespace(mb_substr($s,$z,$ts[$j][0]-$z))){$z=$ts[$j][1];++$j;}
            $tail=mb_substr($s,$z);if(preg_match('/^(?:%| (?:USD|EUR|GBP|milliseconds?|ms|seconds?|s|minutes?|hours?|bytes?|KB|MB|GB))(?=$|[^\p{L}\p{M}\p{N}_])/u',$tail,$unit)){$z+=mb_strlen($unit[0]);while(isset($ts[$j])&&$ts[$j][0]<$z){++$j;}}
            if($a>0&&in_array(mb_substr($s,$a-1,1),['-','+'],true)&&($a===1||!CDCA_C2_Unicode::word(mb_substr($s,$a-2,1)))){--$a;}
            $value=self::number(mb_substr($s,$a,$z-$a));$ids=self::compatible($ledger,'number',$value);self::need($discover||(bool)$ids,'FACT_NOT_IN_EVIDENCE');$out[]=[$a,$z,'number',$ids,$value];$i=$j;
            }catch(CDCA_C2_Error $e){$this->failure($a,$e);$out[]=[$a,$z??$b,'number',[],null];$i=max($i+1,$j);}
        }
        return $out;
    }
    /** List syntax is recognized before LF folding; code-point lengths never change. */
    private static function listSource(string $raw): string {
        return preg_replace_callback('/^[ \t]*(?:[-*] |[1-9][0-9]*\. )/m',static fn($m)=>'.'.str_repeat(' ',mb_strlen($m[0])-1),$raw);
    }
    public function scan(string $raw,array $ledger,bool $defer=false): array {
        // The lexical comparison grammar folds CR/LF; actual article fields are
        // checked unchanged by checkDocument BEFORE entering this scanner.
        CDCA_C2_Unicode::assertText(str_replace("\r",'',$raw));[$s,$map]=CDCA_C2_Unicode::comparison(self::listSource($raw));$this->collect=true;$this->failures=[];
        try{
            $spans=$this->numerical($s,$ledger);$spans=array_merge($spans,$this->names($s,$ledger,$spans));
            foreach(CDCA_C2_Unicode::chars($s) as $i=>$c){if(CDCA_C2_Unicode::category($c)[0]==='N'){$inside=false;foreach($spans as $p){if($p[0]<=$i&&$i<$p[1]){$inside=true;break;}}if(!$inside){$this->failure($i,new CDCA_C2_Error('UNSUPPORTED_FACT_FORMAT'));}}}
        }finally{$this->collect=false;}
        foreach($this->failures as &$failure){$failure[0]=$map[$failure[0]][0];}unset($failure);
        $out=[];foreach($spans as [$a,$b,$kind,$ids]){if($ids){$out[]=[$map[$a][0],$map[$b-1][1],$kind,$ids];}}usort($out,static fn($a,$b)=>$a[0]<=>$b[0]);
        if(!$defer){$this->firstFailure();}return $out;
    }
    /** Numeric facts only; names require separately reviewed, source-bound annotations. */
    public function discover(string $raw,array $reviewedHints=[]): array {
        [$s,$map]=CDCA_C2_Unicode::comparison(self::listSource($raw));$out=[];
        foreach($this->numerical($s,$reviewedHints,true) as [$a,$b,$kind,$ids,$value]){$out[]=['start'=>$map[$a][0],'end'=>$map[$b-1][1],'kind'=>$kind,'canonical'=>$value];}
        return $out;
    }
    public function checkField(string $text,array $ledger,?array $bindings=null,string $field='/text'): array {
        $spans=$this->scan($text,$ledger,true);if($bindings===null){$this->firstFailure();return $spans;}
        $used=[];$seen=[];
        foreach($spans as [$a,$b,$kind,$ids]){$matches=[];foreach($bindings as $i=>$v){if(($v->field??null)===$field&&$v->start===$a&&$v->end===$b&&in_array($v->fact_id,$ids,true)){$matches[]=$i;}}if(count($matches)!==1){$this->failures[]=[$a,'UNBOUND_FACT'];}else{$used[]=$matches[0];}}
        $this->firstFailure();
        $lastEnd=-1;foreach($bindings as $b){if(($b->field??null)!==$field){continue;}self::need($b->start>=$lastEnd&&$b->end>$b->start&&$b->end<=mb_strlen($text),'UNBOUND_FACT');$lastEnd=$b->end;}
        $actual=array_keys(array_filter($bindings,static fn($v)=>($v->field??null)===$field));sort($used);sort($actual);self::need($used===$actual,'UNBOUND_FACT');return $spans;
    }
    public function checkDocument(stdClass $doc,array $ledger): void {
        $fields=['/title'=>$doc->title,'/summary'=>$doc->summary];foreach($doc->sections as $i=>$s){$fields['/sections/'.$i.'/body']=$s->body;}
        if(isset($doc->illustration_prompt)&&$doc->illustration_prompt!==null){self::fail('ILLUSTRATION_DISABLED');}
        foreach($fields as $text){CDCA_C2_Unicode::assertText($text);}
        foreach($fields as $field=>$text){$this->checkField($text,$ledger,$doc->fact_bindings,$field);}
        foreach($doc->fact_bindings as $b){self::need(isset($fields[$b->field]),'UNBOUND_FACT');}
    }
}
