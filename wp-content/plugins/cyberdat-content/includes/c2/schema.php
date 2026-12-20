<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

final class CDCA_C2_Schema {
    private object $validator;
    private array $ids=[];
    public readonly string $directory;
    public function __construct(?string $directory=null,?self $projectionFor=null) {
        $autoload=dirname(__DIR__,2).'/vendor/autoload.php';
        CDCA_C2_Error::need(is_file($autoload),'CAPACITY_UNAVAILABLE');require_once $autoload;
        $this->directory=$directory??dirname(__DIR__,2).'/resources/c2';
        $expectedCount=CDCA_C2_Limits::policy()['protocols'][$this->protocol()]['schema_count'];
        if(in_array($this->protocol(),['2.3','2.4','2.5'],true)){
            $manifest=json_decode(file_get_contents($this->directory.'/manifest.json'),true,32,JSON_THROW_ON_ERROR);$expected=[];
            foreach($manifest['files'] as $entry){if(str_ends_with($entry['path'],'.schema.json')){$expected[]=$entry['path'];$path=$this->directory.'/'.$entry['path'];CDCA_C2_Error::need(is_file($path)&&!is_link($path)&&hash_equals($entry['sha256'],hash_file('sha256',$path)),'CAPACITY_UNAVAILABLE');}}
            CDCA_C2_Error::need(count($expected)===$expectedCount,'CAPACITY_UNAVAILABLE');
        }
        $projectionLimit=null;if($projectionFor!==null){CDCA_C2_Error::need($this->protocol()==='2.1'&&in_array($projectionFor->protocol(),['2.4','2.5'],true),'CAPACITY_UNAVAILABLE');$destination=json_decode(file_get_contents($projectionFor->directory.'/snapshot.schema.json'),true,64,JSON_THROW_ON_ERROR);$projectionLimit=$destination['properties']['fact_ledger']['items']['properties']['locations']['maxItems'];CDCA_C2_Error::need(is_int($projectionLimit)&&$projectionLimit>0,'CAPACITY_UNAVAILABLE');}
        $schemas=[];
        foreach(glob($this->directory.'/*.schema.json') as $file){$s=json_decode(file_get_contents($file),false,32,JSON_THROW_ON_ERROR);if($projectionLimit!==null&&basename($file)==='snapshot.schema.json'){$s->properties->fact_ledger->items->properties->locations->maxItems=$projectionLimit;}$schemas[$s->{'$id'}]=$s;$this->ids[basename($file)]=$s->{'$id'};}
        CDCA_C2_Error::need(count($schemas)===$expectedCount&&$expectedCount>0,'CAPACITY_UNAVAILABLE');
        $resolver=new class(array_keys($schemas)) extends \Opis\JsonSchema\Resolvers\SchemaResolver {
            public function __construct(private array $known) {}
            public function resolve(\Opis\JsonSchema\Uri $uri) {
                if(!in_array(explode('#',(string)$uri,2)[0],$this->known,true)){return null;}
                return parent::resolve($uri);
            }
        };
        foreach($schemas as $s){$resolver->registerRaw($s);}
        $options=['allowFormats'=>true,'allowFilters'=>false,'allowMappers'=>false,'allowTemplates'=>false,'allowGlobals'=>false,'allowDefaults'=>false,'allowSlots'=>false,'allowKeywordValidators'=>false,'allowPragmas'=>false,'allowDataKeyword'=>false];
        $loader=new \Opis\JsonSchema\SchemaLoader(new \Opis\JsonSchema\Parsers\SchemaParser([],$options),$resolver,false);
        $this->validator=new \Opis\JsonSchema\Validator($loader);
    }
    public function validate(string $name,mixed $value): void {
        [$file,$fragment]=array_pad(explode('#',$name,2),2,'');
        CDCA_C2_Error::need(isset($this->ids[$file]),'INVALID_SCHEMA');
        try{$ok=$this->validator->validate($value,$this->ids[$file].($fragment!==''?'#'.$fragment:''))->isValid();}
        catch(Throwable $e){throw new CDCA_C2_Error('INVALID_SCHEMA');}
        CDCA_C2_Error::need($ok,'INVALID_SCHEMA');
    }
    public function protocol(): string {return str_ends_with($this->directory,'/group')?'2.5':(str_ends_with($this->directory,'/story')?'2.4':(str_ends_with($this->directory,'/v31')?'2.3':(str_ends_with($this->directory,'/v3')?'2.2':'2.1')));}
    public function factsPolicy(): string {return CDCA_C2_Limits::policy()['protocols'][$this->protocol()]['facts'];}
    /** Internal base shape under the DESTINATION profile's already normative ledger limit. Old wire validation is unchanged. */
    public static function projection(string $protocol):self {return new self(null,match($protocol){'2.4'=>self::story(),'2.5'=>self::group(),default=>throw new CDCA_C2_Error('UNSUPPORTED_PROTOCOL')});}
    public static function group(): self {return new self(dirname(__DIR__,2).'/resources/c2/group');}
    public static function story(): self {return new self(dirname(__DIR__,2).'/resources/c2/story');}
    public static function article31(): self {return new self(dirname(__DIR__,2).'/resources/c2/v31');}
    public static function article(): self {return new self(dirname(__DIR__,2).'/resources/c2/v3');}
    public function caps(): array {
        $v=json_decode(file_get_contents(($this->protocol()==='2.5'?dirname($this->directory).'/story':$this->directory).'/caps.json'),true,32,JSON_THROW_ON_ERROR);
        CDCA_C2_Error::need($v['revision']==='c2-caps/2','CAPACITY_UNAVAILABLE');
        return array_merge($v['acronyms'],$v['weekdays'],$v['months'],$v['pronouns']);
    }
}
