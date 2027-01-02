<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/guardrails.php';
require_once __DIR__.'/group-facts.php';
require_once __DIR__.'/investigation.php';
require_once __DIR__.'/investigation-publishers.php';

/** The original queue/version/audit tables remain authoritative. Only C2 metadata is additive. */
class CDCA_C2_Store extends CDCA_Store {
    private int $depth=0;
    private ?array $identity=null;
    private array $sourceGuards=[];
    private $freshness;
    private $uuid;
    public function __construct(public readonly CDCA_C2_Config $config,public readonly CDCA_C2_Schema $schema,public readonly CDCA_C2_Facts $facts,$db=null,$prefix=null,$clock=null,?callable $freshness=null,?callable $uuid=null,public readonly string $imagePolicy='c2-illustrations/1') {
        CDCA_C2_Error::need(in_array($imagePolicy,['c2-illustrations/1','c2-illustrations/2'],true),'UNSUPPORTED_PROTOCOL');
        parent::__construct($db,$prefix,$clock);$this->freshness=$freshness??fn($j,$m=null)=>CDCA_Source_Change::state($this,$j,$m);$this->uuid=$uuid??static function(){ $b=random_bytes(16);$b[6]=chr((ord($b[6])&15)|64);$b[8]=chr((ord($b[8])&63)|128);$h=bin2hex($b);return substr($h,0,8).'-'.substr($h,8,4).'-'.substr($h,12,4).'-'.substr($h,16,4).'-'.substr($h,20); };
    }
    public function tx($f){
        if($this->depth>0){return $f();}$this->depth++;
        try{
            $this->query('SET TRANSACTION ISOLATION LEVEL READ COMMITTED');
            $result=parent::tx(function()use($f){$v=$f();foreach($this->sourceGuards as [$job,$meta,$written]){$this->fresh($job,$meta,$written);}if($this->identity!==null){$this->authenticate($this->identity['worker'],$this->identity['key'],$this->identity['token'],true);}return $v;});
            if(function_exists('cdca_cover_register_frozen_vendor')){foreach($this->sourceGuards as [$job,$meta]){try{cdca_cover_register_frozen_vendor($this->input($meta));}catch(Throwable $e){error_log('C2_VENDOR_REGISTRATION_FAILED job='.(int)$job['id'].' class='.get_class($e));}}}
            return $result;
        }finally{--$this->depth;$this->sourceGuards=[];}
    }
    public static function c2Schemas(string $p,string $charset): array {
        return [
            "CREATE TABLE {$p}c2_workers (
                worker_id varchar(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                disabled tinyint(4) NOT NULL DEFAULT 0,
                blocked varchar(32) NOT NULL DEFAULT '',
                updated bigint(20) NOT NULL,
                PRIMARY KEY  (worker_id)
            ) ENGINE=InnoDB $charset",
            "CREATE TABLE {$p}c2_keys (
                key_id char(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                worker_id varchar(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                verifier char(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                scopes varchar(160) NOT NULL,
                issued_at bigint(20) NOT NULL,
                expires_at bigint(20) NOT NULL,
                revoked_at bigint(20) NOT NULL DEFAULT 0,
                actor varchar(64) NOT NULL,
                KEY worker (worker_id),
                PRIMARY KEY  (key_id)
            ) ENGINE=InnoDB $charset",
            "CREATE TABLE {$p}c2_control (
                id int(11) NOT NULL,
                mode varchar(10) NOT NULL,
                revision int(11) NOT NULL DEFAULT 1,
                updated bigint(20) NOT NULL,
                PRIMARY KEY  (id)
            ) ENGINE=InnoDB $charset",
            "CREATE TABLE {$p}c2_jobs (
                job_id bigint(20) unsigned NOT NULL,
                snapshot_revision int(11) NOT NULL,
                parent_revision int(11) NOT NULL,
                blocked varchar(64) NOT NULL DEFAULT '',
                lease_id char(36) NOT NULL DEFAULT '',
                claim_id char(36) NOT NULL DEFAULT '',
                input_profile varchar(32) NOT NULL DEFAULT '',
                started bigint(20) NOT NULL DEFAULT 0,
                deadline bigint(20) NOT NULL DEFAULT 0,
                PRIMARY KEY  (job_id)
            ) ENGINE=InnoDB $charset",
            "CREATE TABLE {$p}c2_snapshots (
                job_id bigint(20) unsigned NOT NULL,
                revision int(11) NOT NULL,
                input_json longtext NOT NULL,
                input_hash char(64) NOT NULL,
                source_hash char(64) NOT NULL,
                brief_hash char(64) NOT NULL,
                legacy_brief longtext NOT NULL,
                created bigint(20) NOT NULL,
                actor varchar(64) NOT NULL,
                PRIMARY KEY  (job_id,revision)
            ) ENGINE=InnoDB $charset",
            "CREATE TABLE {$p}c2_attempts (
                lease_id char(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                job_id bigint(20) unsigned NOT NULL,
                snapshot_revision int(11) NOT NULL,
                attempt int(11) NOT NULL,
                worker_id varchar(32) NOT NULL,
                started bigint(20) NOT NULL,
                closed bigint(20) NOT NULL DEFAULT 0,
                outcome varchar(64) NOT NULL DEFAULT '',
                UNIQUE KEY attempt (job_id,snapshot_revision,attempt),
                PRIMARY KEY  (lease_id)
            ) ENGINE=InnoDB $charset",
            "CREATE TABLE {$p}c2_variants (
                job_id bigint(20) unsigned NOT NULL,
                snapshot_revision int(11) NOT NULL,
                profile varchar(32) NOT NULL,
                base_hash char(64) NOT NULL,
                input_hash char(64) NOT NULL,
                input_json longtext NOT NULL,
                created bigint(20) NOT NULL,
                PRIMARY KEY  (job_id,snapshot_revision,profile)
            ) ENGINE=InnoDB $charset",
            "CREATE TABLE {$p}c2_receipts (
                receipt_key char(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                worker_id varchar(32) NOT NULL,
                operation varchar(12) NOT NULL,
                job_id bigint(20) unsigned NOT NULL DEFAULT 0,
                body_hash char(64) NOT NULL,
                ack longtext NOT NULL,
                created bigint(20) NOT NULL,
                expires_at bigint(20) NULL,
                KEY expiry (expires_at),
                PRIMARY KEY  (receipt_key)
            ) ENGINE=InnoDB $charset",
        ];
    }
    private function quiet(callable $f): mixed {$old=$this->db->suppress_errors(true);try{return $f();}finally{$this->db->suppress_errors($old);}}
    private function row(string $sql): ?array { $v=$this->quiet(fn()=>$this->db->get_row($sql,ARRAY_A));CDCA_C2_Error::need(!$this->db->last_error,'DATABASE_UNAVAILABLE');return $v?:null; }
    private function rows(string $sql): array { $v=$this->quiet(fn()=>$this->db->get_results($sql,ARRAY_A));CDCA_C2_Error::need(!$this->db->last_error,'DATABASE_UNAVAILABLE');return $v?:[]; }
    private function insert(string $table,array $data): void {CDCA_C2_Error::need($this->quiet(fn()=>$this->db->insert($this->p.$table,$data))!==false,'DATABASE_UNAVAILABLE');}
    private function update(string $table,array $data,array $where): void {CDCA_C2_Error::need($this->quiet(fn()=>$this->db->update($this->p.$table,$data,$where))!==false,'DATABASE_UNAVAILABLE');}
    public function read($id,$lock=false){return $this->quiet(fn()=>parent::read($id,$lock));}
    public function write($id,$data){return $this->quiet(fn()=>parent::write($id,$data));}
    public function event($id,$action,$from,$to,$actor){return $this->quiet(fn()=>parent::event($id,$action,$from,$to,$actor));}
    public function mode(): string { $v=$this->row("SELECT mode FROM {$this->p}c2_control WHERE id=1".($this->depth>0?' FOR UPDATE':''));CDCA_C2_Error::need($v&&in_array($v['mode'],['running','paused','draining'],true),'CAPACITY_UNAVAILABLE');return $v['mode']; }
    public function control(): stdClass {$mode=$this->mode();return CDCA_C2_JSON::object(['mode'=>$mode,'poll_after_seconds'=>CDCA_C2_Limits::get('heartbeat_seconds'),'stop_after_current'=>$mode==='draining']);}
    public function operatorMode(string $mode): void {CDCA_C2_Error::need(in_array($mode,['running','paused','draining'],true),'INVALID_SCHEMA');$this->tx(function()use($mode){$v=$this->row("SELECT * FROM {$this->p}c2_control WHERE id=1 FOR UPDATE");CDCA_C2_Error::need($v!==null,'CAPACITY_UNAVAILABLE');$this->update('c2_control',['mode'=>$mode,'revision'=>(int)$v['revision']+1,'updated'=>$this->now()],['id'=>1]);});}
    public function operatorIssue(string $worker,string $keyId,string $verifier,string $actor): void {
        CDCA_C2_Error::need((bool)preg_match('/^[a-z0-9-]{1,32}$/D',$worker)&&(bool)preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/D',$keyId)&&(bool)preg_match('/^[a-f0-9]{64}$/D',$verifier),'INVALID_SCHEMA');
        $this->tx(function()use($worker,$keyId,$verifier,$actor){
            $this->query($this->db->prepare("INSERT IGNORE INTO {$this->p}c2_workers(worker_id,disabled,updated) VALUES(%s,0,%d)",$worker,$this->now()));
            $this->row($this->db->prepare("SELECT * FROM {$this->p}c2_workers WHERE worker_id=%s FOR UPDATE",$worker));
            CDCA_C2_Error::need($this->row($this->db->prepare("SELECT key_id FROM {$this->p}c2_keys WHERE key_id=%s",$keyId))===null,'IDEMPOTENCY_CONFLICT');
            $old=$this->rows($this->db->prepare("SELECT key_id,expires_at FROM {$this->p}c2_keys WHERE worker_id=%s AND revoked_at=0 AND expires_at>%d ORDER BY issued_at DESC,key_id FOR UPDATE",$worker,$this->now()));
            foreach($old as $i=>$k){$this->update('c2_keys',$i===0?['expires_at'=>min((int)$k['expires_at'],$this->now()+CDCA_C2_Limits::get('key_overlap_seconds'))]:['revoked_at'=>$this->now()],['key_id'=>$k['key_id']]);}
            $this->insert('c2_keys',['key_id'=>$keyId,'worker_id'=>$worker,'verifier'=>$verifier,'scopes'=>json_encode(['claim','heartbeat','complete','fail','status']),'issued_at'=>$this->now(),'expires_at'=>$this->now()+CDCA_C2_Limits::get('key_days')*24*60*60,'revoked_at'=>0,'actor'=>$actor]);
            $this->update('c2_workers',['disabled'=>0,'updated'=>$this->now()],['worker_id'=>$worker]);
        });
    }
    public function operatorImageScope(string $worker,string $key,bool $allow): void {
        $this->tx(function()use($worker,$key,$allow){$row=$this->row($this->db->prepare("SELECT * FROM {$this->p}c2_keys WHERE worker_id=%s AND key_id=%s FOR UPDATE",$worker,$key));CDCA_C2_Error::need($row!==null,'WORKER_FORBIDDEN');$scopes=['claim','heartbeat','complete','fail','status'];if($allow){$scopes[]='illustrations.upload';}$this->update('c2_keys',['scopes'=>json_encode($scopes)],['key_id'=>$key]);});
    }
    public function operatorRevoke(string $worker,?string $keyId=null): void {$this->tx(function()use($worker,$keyId){$this->row($this->db->prepare("SELECT * FROM {$this->p}c2_workers WHERE worker_id=%s FOR UPDATE",$worker));if($keyId===null){$this->query($this->db->prepare("UPDATE {$this->p}c2_keys SET revoked_at=%d WHERE worker_id=%s AND revoked_at=0",$this->now(),$worker));$this->update('c2_workers',['disabled'=>1,'updated'=>$this->now()],['worker_id'=>$worker]);}else{$this->query($this->db->prepare("UPDATE {$this->p}c2_keys SET revoked_at=%d WHERE worker_id=%s AND key_id=%s AND revoked_at=0",$this->now(),$worker,$keyId));}});}
    public function operatorUnblock(string $worker): void {$this->tx(function()use($worker){$this->row($this->db->prepare("SELECT * FROM {$this->p}c2_workers WHERE worker_id=%s FOR UPDATE",$worker));$this->update('c2_workers',['blocked'=>'','updated'=>$this->now()],['worker_id'=>$worker]);});}
    public function authenticate(string $worker,string $key,string $token,bool $lock=false): array {
        CDCA_C2_Error::need((bool)preg_match('/^[a-z0-9-]{1,32}$/D',$worker)&&(bool)preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/D',$key)&&(bool)preg_match('/^[a-f0-9]{64}$/D',$token),'WORKER_FORBIDDEN');$suffix=$lock?' FOR UPDATE':'';
        $w=$this->row($this->db->prepare("SELECT * FROM {$this->p}c2_workers WHERE worker_id=%s".$suffix,$worker));
        $k=$this->row($this->db->prepare("SELECT * FROM {$this->p}c2_keys WHERE key_id=%s AND worker_id=%s".$suffix,$key,$worker));
        CDCA_C2_Error::need($w!==null&&$k!==null&&hash_equals($k['verifier'],hash('sha256',$token)),'WORKER_FORBIDDEN');
        CDCA_C2_Error::need(!(int)$w['disabled']&&!(int)$k['revoked_at'],'KEY_REVOKED');CDCA_C2_Error::need((int)$k['expires_at']>$this->now(),'KEY_EXPIRED');
        CDCA_C2_Error::need(in_array(json_decode($k['scopes'],true),[['claim','heartbeat','complete','fail','status'],['claim','heartbeat','complete','fail','status','illustrations.upload']],true),'WORKER_FORBIDDEN');return $k;
    }
    private function rateContract(string $worker): void {
        $this->query($this->db->prepare("INSERT IGNORE INTO {$this->p}agents (worker_id,last_seen,window_start,requests) VALUES (%s,%d,%d,0)",$worker,$this->now(),$this->now()));
        $a=$this->row($this->db->prepare("SELECT * FROM {$this->p}agents WHERE worker_id=%s FOR UPDATE",$worker));
        $count=$this->now()-(int)$a['window_start']>=CDCA_C2_Limits::get('rate_window_seconds')?0:(int)$a['requests'];
        CDCA_C2_Error::need($count<CDCA_C2_Limits::get('rate_requests'),'RATE_LIMITED');
        $this->update('agents',['last_seen'=>$this->now(),'window_start'=>$count===0?$this->now():(int)$a['window_start'],'requests'=>$count+1],['worker_id'=>$worker]);
    }
    public function chargeAuthenticated(string $worker,string $key,string $token): void {
        $this->tx(function()use($worker,$key,$token){$this->authenticate($worker,$key,$token,true);$this->rateContract($worker);});
    }
    public function runAuthenticated(string $worker,string $key,string $token,callable $f,bool $charge=true): mixed {
        // Admission accounting commits even when the later schema/content/transaction fails.
        if($charge){$this->chargeAuthenticated($worker,$key,$token);}
        $this->identity=['worker'=>$worker,'key'=>$key,'token'=>$token];
        try{return $this->tx(function()use($worker,$key,$token,$f){$k=$this->authenticate($worker,$key,$token,true);return $f($k);});}
        finally{$this->identity=null;}
    }
    public function freeze(int $id,stdClass $input,string $legacyBriefHash,string $actor,bool $fixture=false,?array $audit=null): void {
        $wire=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-job/'.$this->schema->protocol(),'protocol'=>$this->schema->protocol(),'input'=>$input,'input_sha256'=>CDCA_C2_JSON::hash($input),'lease'=>['lease_id'=>'00000000-0000-4000-8000-000000000001','lease_token'=>str_repeat('0',64),'attempt'=>1,'issued_at'=>gmdate('Y-m-d\TH:i:s\Z',$this->now()),'expires_at'=>gmdate('Y-m-d\TH:i:s\Z',$this->now()+CDCA_C2_Limits::get('lease_seconds')),'attempt_deadline'=>gmdate('Y-m-d\TH:i:s\Z',$this->now()+CDCA_C2_Limits::get('attempt_deadline_seconds')),'heartbeat_seconds'=>CDCA_C2_Limits::get('heartbeat_seconds')]]);
        $this->schema->validate('job.schema.json',$wire);if($this->schema->protocol()!=='2.1'){CDCA_C2_Error::need(strlen(CDCA_C2_JSON::canonical($wire))<=CDCA_C2_Limits::get('job_bytes'),'JOB_TOO_LARGE');}
        // An investigation has no CVE, no ledger and no group: its own contract checks the frozen report (c2-investigation/2).
        $investigation=$this->schema->protocol()==='2.5'&&CDCA_C2_Investigation::is($input);
        if($investigation){CDCA_C2_Investigation::input($input,CDCA_C2_Investigation_Publishers::listed());}elseif($this->schema->protocol()==='2.5'){CDCA_C2_Group::validate($input);}elseif($this->schema->protocol()==='2.4'){CDCA_C2_Story_Input::validate($input);}elseif(in_array($this->schema->protocol(),['2.3','2.4','2.5'],true)){CDCA_C2_Input31::validateBrief($input);}
        $snapshot=new CDCA_C2_Snapshot($this->schema,$this->facts);CDCA_C2_Error::need(CDCA_C2_JSON::canonical($input->brief->target)===CDCA_C2_JSON::canonical($input->evidence_snapshot->scope->target),'INPUT_CHANGED');if(!$investigation){$snapshot->validate($input->evidence_snapshot,$fixture);}
        CDCA_C2_Error::need($input->job_id===$id&&hash_equals(CDCA_C2_JSON::hash($input->evidence_snapshot),$input->evidence_sha256),'INPUT_CHANGED');
        CDCA_C2_Error::need(CDCA_C2_JSON::canonical($input->generation->allowed_models)===CDCA_C2_JSON::canonical($this->config->models()),'MODEL_NOT_ALLOWED');
        if(!$investigation){$this->facts->checkField($input->brief->subject,$input->evidence_snapshot->fact_ledger);
        foreach($input->brief->editorial_guidance as $text){$this->facts->checkField($text,$input->evidence_snapshot->fact_ledger);}}
        $this->tx(function()use($id,$input,$legacyBriefHash,$actor,$fixture,$audit){$j=$this->read($id,true);CDCA_C2_Error::need($j['status']==='queued'&&!(int)$j['is_test']&&(int)$j['revision']===$input->revision&&in_array($this->source($j,null),['same','technical'],true),'INPUT_CHANGED');$hash=CDCA_C2_JSON::hash($input);
            $legacy=(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&$fixture)?[]:cdca_job_brief($j);
            if($legacy){CDCA_C2_Error::need(hash_equals(cdca_hash($legacy),$legacyBriefHash),'INPUT_CHANGED');}
            $old=$this->row($this->db->prepare("SELECT input_hash FROM {$this->p}c2_snapshots WHERE job_id=%d AND revision=%d",$id,$input->revision));
            if($old){CDCA_C2_Error::need(hash_equals($old['input_hash'],$hash),'INPUT_CHANGED');return;}
            if(!$fixture){CDCA_C2_Error::need($audit!==null&&is_string($audit['original_input_json']??null)&&hash_equals(hash('sha256',$audit['original_input_json']),$audit['manifest']['original_sha256']??'')&&hash_equals(CDCA_C2_JSON::hash(CDCA_C2_JSON::object($audit['manifest']??[])),$input->evidence_snapshot->scope->audit_sha256),'INPUT_CHANGED');$legacy['c2_scope_audit']=$audit;}else{CDCA_C2_Error::need(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST,'WORKER_FORBIDDEN');$legacy['__c2_isolated_fixture']=true;}
            CDCA_C2_Error::need(strlen(cdca_json($legacy))<=8388608,'CAPACITY_UNAVAILABLE');
            $this->insert('c2_snapshots',['job_id'=>$id,'revision'=>$input->revision,'input_json'=>CDCA_C2_JSON::canonical($input),'input_hash'=>$hash,'source_hash'=>$j['source_hash'],'brief_hash'=>$legacyBriefHash,'legacy_brief'=>cdca_json($legacy),'created'=>$this->now(),'actor'=>$actor]);
            $this->query($this->db->prepare("INSERT INTO {$this->p}c2_jobs(job_id,snapshot_revision,parent_revision,blocked) VALUES(%d,%d,%d,'') ON DUPLICATE KEY UPDATE snapshot_revision=VALUES(snapshot_revision),parent_revision=VALUES(parent_revision),blocked='',lease_id='',claim_id='',started=0,deadline=0",$id,$input->revision,$input->revision));$this->event($id,'c2_snapshot_frozen','queued','queued',$actor);$this->sourceGuards[]=[$j,$this->meta($id),false];
        });
    }
    private function meta(int $id): array {$v=$this->row($this->db->prepare("SELECT m.*,s.input_json,s.input_hash,s.source_hash,s.brief_hash,s.legacy_brief,s.created FROM {$this->p}c2_jobs m JOIN {$this->p}c2_snapshots s ON s.job_id=m.job_id AND s.revision=m.snapshot_revision WHERE m.job_id=%d FOR UPDATE",$id));CDCA_C2_Error::need($v!==null,'STALE_LEASE');if($v['lease_id']!==''&&($v['input_profile']??'')==='group_cve_facts'){$v=$this->groupVariant($id,$v);}return $v;}
    private function groupVariant(int $id,array $m):array {
        CDCA_C2_Error::need($this->schema->protocol()==='2.5','UNSUPPORTED_PROTOCOL');$base=$this->input($m);unset($base->brief->per_cve_facts,$base->brief->group_headline_facts);$baseHash=CDCA_C2_JSON::hash($base);
        $row=$this->row($this->db->prepare("SELECT * FROM {$this->p}c2_variants WHERE job_id=%d AND snapshot_revision=%d AND profile='group_cve_facts' FOR UPDATE",$id,$m['snapshot_revision']));
        if(!$row){$variant=CDCA_C2_Group_Facts::extend($base);$this->schema->validate('job.schema.json#/properties/input',$variant);$row=['job_id'=>$id,'snapshot_revision'=>$m['snapshot_revision'],'profile'=>'group_cve_facts','base_hash'=>$baseHash,'input_hash'=>CDCA_C2_JSON::hash($variant),'input_json'=>CDCA_C2_JSON::canonical($variant),'created'=>$this->now()];$this->insert('c2_variants',$row);}
        CDCA_C2_Error::need(hash_equals($baseHash,$row['base_hash']),'INPUT_CHANGED');$m['input_json']=$row['input_json'];$m['input_hash']=$row['input_hash'];CDCA_C2_Group_Facts::validate($this->input($m));return $m;
    }
    /** The record in Research beside the frozen material: same, technical, changed or refused. A test may answer with true or false. */
    private function source(array $j,?array $m): string {$v=call_user_func($this->freshness,$j,$m);return is_string($v)?$v:($v?'same':'refused');}
    /** The frozen input is whole and still the one of this job. This part does not look at Research. */
    private function whole(array $j,array $m): void {
        $private=json_decode($m['legacy_brief'],true,32,JSON_THROW_ON_ERROR);$fixture=defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&($private['__c2_isolated_fixture']??false)===true;
        if(!$fixture){$audit=$private['c2_scope_audit']??null;CDCA_C2_Error::need(is_array($audit)&&is_string($audit['original_input_json']??null)&&hash_equals(hash('sha256',$audit['original_input_json']),$audit['manifest']['original_sha256']??'')&&hash_equals(CDCA_C2_JSON::hash(CDCA_C2_JSON::object($audit['manifest']??[])),$this->input($m)->evidence_snapshot->scope->audit_sha256),'INPUT_CHANGED');}
        CDCA_C2_Error::need(hash_equals($j['source_hash'],$m['source_hash']),'INPUT_CHANGED');
        CDCA_C2_Error::need(CDCA_C2_JSON::canonical($this->input($m)->generation->allowed_models)===CDCA_C2_JSON::canonical($this->config->models()),'INPUT_CHANGED');
        if(!$fixture){CDCA_C2_Error::need(hash_equals(cdca_hash(cdca_job_brief($j)),$m['brief_hash']),'INPUT_CHANGED');}
    }
    /** $written: the worker is done with it. A record that changed meanwhile is told to the owner on the card and refuses nothing. */
    private function fresh(array $j,array $m,bool $written=false): void {
        $this->whole($j,$m);CDCA_C2_Error::need(in_array($this->source($j,$m),$written?['same','technical','changed']:['same','technical'],true),'INPUT_CHANGED');
    }
    /** For the cycle that puts changed jobs right: a state of source(), or models (frozen with other models), or damaged. */
    public function sourceState(int $id): string {
        return $this->tx(function()use($id){$j=$this->read($id,true);$m=$this->meta($id);
            try{$same=CDCA_C2_JSON::canonical($this->input($m)->generation->allowed_models)===CDCA_C2_JSON::canonical($this->config->models());}catch(CDCA_C2_Error $e){return 'damaged';}
            if($same){try{$this->whole($j,$m);}catch(CDCA_C2_Error $e){return 'damaged';}}
            $state=$this->source($j,$m);return $state==='refused'||$same?$state:'models';});
    }
    /** Set aside for new material; the next job is offered instead. */
    public function holdSource(array $j): void {
        $id=(int)$j['id'];$rev=(int)$j['revision'];if($j['status']!=='queued'){$rev++;$this->write($id,['status'=>'queued','revision'=>$rev,'last_error'=>'','updated'=>$this->now()]);}
        $this->update('c2_jobs',['blocked'=>'INPUT_CHANGED','parent_revision'=>$rev],['job_id'=>$id]);$this->event($id,'c2_source_changed',$j['status'],'queued','system');
    }
    /** Operator-only immutable re-freeze. Preserve attempts, snapshots, receipts and audit history. */
    public function operatorRebuild(int $id,callable $builder,string $actor,bool $resetAttempts=false): void {
        $fixture=defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli';
        CDCA_C2_Error::need($fixture||(defined('WP_CLI')&&WP_CLI&&current_user_can('manage_options')),'WORKER_FORBIDDEN');
        $this->tx(function()use($id,$builder,$actor,$resetAttempts){
            CDCA_C2_Error::need($this->mode()==='paused','CAPACITY_UNAVAILABLE');$job=$this->read($id,true);
            CDCA_C2_Error::need($job['status']==='queued'&&!(int)$job['is_test']&&(int)$job['lease_until']===0&&($resetAttempts||(int)$job['attempts']<CDCA_C2_Limits::get('attempts')),'STALE_LEASE');
            CDCA_C2_Error::need((int)$this->db->get_var($this->db->prepare("SELECT COUNT(*) FROM {$this->p}versions WHERE job_id=%d",$id))===0,'IDEMPOTENCY_CONFLICT');
            $next=$job;$next['revision']=(int)$job['revision']+1;$built=$builder($next);
            CDCA_C2_Error::need(is_array($built)&&($built['input']??null) instanceof stdClass,'INVALID_SCHEMA');
            $changes=['revision'=>$next['revision'],'last_error'=>'','next_attempt'=>0,'updated'=>$this->now()];if($resetAttempts){$changes['attempts']=0;}$this->write($id,$changes);
            $this->freeze($id,$built['input'],$built['legacy_brief_hash'],$actor,$built['fixture']??false,$built['audit']??null);
            $this->event($id,'c2_snapshot_rebuilt','queued','queued',$actor);if($resetAttempts){$this->event($id,'c2_attempt_counter_reset','queued','queued',$actor);}
        });
    }
    private function receipt(string $worker,string $op,string $id,stdClass $body): ?stdClass {
        $key=hash('sha256',($this->schema->protocol()!=='2.1'?$this->schema->protocol().':':'').$worker.':'.$op.':'.$id);$r=$this->row($this->db->prepare("SELECT * FROM {$this->p}c2_receipts WHERE receipt_key=%s FOR UPDATE",$key));if(!$r){return null;}
        CDCA_C2_Error::need(hash_equals($r['body_hash'],CDCA_C2_JSON::hash($body)),'IDEMPOTENCY_CONFLICT');
        if($r['expires_at']!==null&&(int)$r['expires_at']<=$this->now()){throw new CDCA_C2_Error($op==='claim'?'STALE_LEASE':'IDEMPOTENCY_CONFLICT');}
        return json_decode($r['ack'],false,32,JSON_THROW_ON_ERROR);
    }
    private function saveReceipt(string $worker,string $op,string $id,stdClass $body,stdClass $ack,int $job,?int $ttl): void {
        $this->insert('c2_receipts',['receipt_key'=>hash('sha256',($this->schema->protocol()!=='2.1'?$this->schema->protocol().':':'').$worker.':'.$op.':'.$id),'worker_id'=>$worker,'operation'=>$op,'job_id'=>$job,'body_hash'=>CDCA_C2_JSON::hash($body),'ack'=>CDCA_C2_JSON::canonical($ack),'created'=>$this->now(),'expires_at'=>$ttl===null?null:$this->now()+$ttl]);
    }
    private function input(array $m): stdClass {
        try{$input=json_decode($m['input_json'],false,32,JSON_THROW_ON_ERROR);CDCA_C2_Error::need($input instanceof stdClass&&hash_equals($m['input_hash'],CDCA_C2_JSON::hash($input)),'INPUT_CHANGED');return $input;}
        catch(JsonException $e){throw new CDCA_C2_Error('INPUT_CHANGED');}
    }
    private function wireJob(array $j,array $m): stdClass {
        return CDCA_C2_JSON::object(['schema'=>'cyberdat-content-job/'.$this->schema->protocol(),'protocol'=>$this->schema->protocol(),'input'=>$this->input($m),'input_sha256'=>$m['input_hash'],'lease'=>['lease_id'=>$m['lease_id'],'lease_token'=>$this->config->leaseToken($j['worker_id'],(int)$j['id'],$m['lease_id'],(int)$j['attempts'],$m['claim_id']),'attempt'=>(int)$j['attempts'],'issued_at'=>gmdate('Y-m-d\TH:i:s\Z',(int)$m['started']),'expires_at'=>gmdate('Y-m-d\TH:i:s\Z',(int)$j['lease_until']),'attempt_deadline'=>gmdate('Y-m-d\TH:i:s\Z',(int)$m['deadline']),'heartbeat_seconds'=>CDCA_C2_Limits::get('heartbeat_seconds')]]);
    }
    private function recoverC2(): void {
        $rows=$this->rows($this->db->prepare("SELECT j.id FROM {$this->p}jobs j JOIN {$this->p}c2_jobs m ON m.job_id=j.id WHERE j.status='processing' AND j.is_test=0 AND j.lease_until<=%d ORDER BY j.id LIMIT 20 FOR UPDATE",$this->now()));
        foreach($rows as $r){$j=$this->read((int)$r['id'],true);$m=$this->meta((int)$r['id']);if($j['status']==='processing'&&(int)$j['lease_until']<=$this->now()){$this->finishFailure($j,$m,'LEASE_EXPIRED',true,'system');}}
    }
    public function claimV2(string $worker,stdClass $request,array $key): stdClass|CDCA_C2_Error {
        $this->recoverSystemErrorsV2();
        $body=CDCA_C2_JSON::object(['capabilities'=>$request->capabilities]);if(isset($request->worker_version)){$body->worker_version=$request->worker_version;}$old=$this->receipt($worker,'claim',$request->claim_id,$body);
        if($old){if($old->job_id===0){return CDCA_C2_JSON::object(['control'=>$this->control(),'job'=>null]);}$j=$this->read($old->job_id,true);$m=$this->meta($old->job_id);CDCA_C2_Error::need($j['status']==='processing'&&$j['worker_id']===$worker&&$m['lease_id']===$old->lease_id&&(int)$j['lease_until']>$this->now(),'STALE_LEASE');return CDCA_C2_JSON::object(['control'=>$this->control(),'job'=>$this->wireJob($j,$m)]);}
        $workerRow=$this->row($this->db->prepare("SELECT blocked FROM {$this->p}c2_workers WHERE worker_id=%s FOR UPDATE",$worker));CDCA_C2_Error::need($workerRow&&$workerRow['blocked']==='','CAPACITY_UNAVAILABLE');
        CDCA_C2_Error::need((int)$key['expires_at']>$this->now()+CDCA_C2_Limits::get('attempt_deadline_seconds'),'KEY_EXPIRING');
        CDCA_C2_Error::need(!array_diff(['gemma4:31b','qwen3.8:27b'],$request->capabilities->models),'MODEL_NOT_ALLOWED');$this->recoverC2();
        $active=$this->row($this->db->prepare("SELECT id FROM {$this->p}jobs WHERE worker_id=%s AND status='processing' AND lease_until>%d LIMIT 1 FOR UPDATE",$worker,$this->now()));CDCA_C2_Error::need($active===null,'ACTIVE_JOB_EXISTS');
        if($this->mode()!=='running'){$this->saveReceipt($worker,'claim',$request->claim_id,$body,CDCA_C2_JSON::object(['job_id'=>0]),0,60);return CDCA_C2_JSON::object(['control'=>$this->control(),'job'=>null]);}
        $profile=$this->schema->protocol()==='2.5'&&in_array('group_cve_facts',$request->capabilities->extensions??[],true)?'group_cve_facts':'';
        $compat=$this->inputCompatibilityClause($worker,$request->worker_version??'',$profile);
        // Only a worker that says so gets an investigation; an older one never sees such a job.
        $brief='cyberdat-content-worker-brief/'.$this->schema->protocol();$briefs=$this->schema->protocol()==='2.5'&&in_array(CDCA_C2_Investigation::EXTENSION,$request->capabilities->extensions??[],true)?[$brief,CDCA_C2_Investigation::BRIEF]:[$brief,$brief];
        // A job whose source changed is set aside for the cycle of the automatic import; the worker gets the next one at once.
        for($held=0;;$held++){
        $eligible=$this->row($this->db->prepare("SELECT j.id FROM {$this->p}jobs j JOIN {$this->p}c2_jobs m ON m.job_id=j.id JOIN {$this->p}c2_snapshots s ON s.job_id=m.job_id AND s.revision=m.snapshot_revision WHERE JSON_UNQUOTE(JSON_EXTRACT(CASE WHEN JSON_VALID(s.input_json) THEN s.input_json ELSE '{}' END,'$.brief.schema')) IN (%s,%s) AND j.is_test=0 AND j.status='queued' AND j.attempts<%d AND j.next_attempt<=%d AND j.revision=m.parent_revision AND m.blocked='' {$compat} ORDER BY j.id LIMIT 1 FOR UPDATE",$briefs[0],$briefs[1],CDCA_C2_Limits::get('attempts'),$this->now()));
        if(!$eligible||$held>=50){$this->saveReceipt($worker,'claim',$request->claim_id,$body,CDCA_C2_JSON::object(['job_id'=>0]),0,60);return CDCA_C2_JSON::object(['control'=>$this->control(),'job'=>null]);}
        $id=(int)$eligible['id'];$j=$this->read($id,true);$m=$this->meta($id);
        try{$this->whole($j,$m);}catch(CDCA_C2_Error $e){break;}/* damaged: said below */
        if(in_array($this->source($j,$m),['same','technical'],true)){break;}$this->holdSource($j);
        }
        // A stored input that cannot be read, or not be given its variant, is set aside like one the checks below refuse: it may not stop the jobs behind it.
        $aside=function(CDCA_C2_Error $e)use($id):CDCA_C2_Error {$this->update('c2_jobs',['blocked'=>$e->getMessage()],['job_id'=>$id]);$this->write($id,['last_error'=>'c2_needs_human_review','updated'=>$this->now()]);$this->event($id,'c2_input_blocked','queued','queued','system:'.$e->getMessage());return $e;};
        try{if($this->schema->protocol()==='2.5'&&CDCA_C2_Investigation::is($this->input($m))){$profile='';}if($profile!==''){$m=$this->groupVariant($id,$m);}}
        catch(Throwable $e){if($e instanceof CDCA_Error||$e instanceof CDCA_C2_Error&&$e->retryable){throw $e;}return $aside($e instanceof CDCA_C2_Error?$e:new CDCA_C2_Error('INPUT_CHANGED'));}
        try{$this->whole($j,$m);}catch(CDCA_C2_Error $e){$this->update('c2_jobs',['blocked'=>$e->getMessage()],['job_id'=>$id]);return $e;}
        try{
            $in=$this->input($m);$this->schema->validate('job.schema.json#/properties/input',$in);
            if(CDCA_C2_Investigation::is($in)){CDCA_C2_Investigation::input($in,CDCA_C2_Investigation_Publishers::listed());}
            else{(new CDCA_C2_Snapshot($this->schema,$this->facts))->validate($in->evidence_snapshot,defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli');}
        }catch(CDCA_C2_Error $e){
            // Commit the block/audit without allocating a lease, incrementing attempts or returning invalid evidence.
            return $aside($e);
        }
        CDCA_C2_Error::need(in_array($in->brief->schema??'',$briefs,true)&&($in->evidence_snapshot->facts_policy??'')===($this->schema->factsPolicy()),'INPUT_CHANGED');
        CDCA_C2_Error::need($in->brief->gate->generation_allowed===true,'EVIDENCE_INSUFFICIENT');
        if(count($this->workerVersions($id))>=CDCA_C2_Limits::get('versions')){$this->update('c2_jobs',['blocked'=>'CAPACITY_UNAVAILABLE'],['job_id'=>$id]);return new CDCA_C2_Error('CAPACITY_UNAVAILABLE');}
        $lease=call_user_func($this->uuid);$attempt=(int)$j['attempts']+1;$revision=(int)$j['revision']+1;
        $pj=$j;$pj['worker_id']=$worker;$pj['attempts']=$attempt;$pj['lease_until']=$this->now()+CDCA_C2_Limits::get('lease_seconds');$pm=$m;$pm['lease_id']=$lease;$pm['claim_id']=$request->claim_id;$pm['started']=$this->now();$pm['deadline']=$this->now()+CDCA_C2_Limits::get('attempt_deadline_seconds');
        if(strlen(CDCA_C2_JSON::canonical($this->wireJob($pj,$pm)))>CDCA_C2_Limits::get('job_bytes')){$this->update('c2_jobs',['blocked'=>'JOB_TOO_LARGE'],['job_id'=>$id]);$this->event($id,'c2_input_blocked','queued','queued','system');return new CDCA_C2_Error('JOB_TOO_LARGE');}
        $this->write($id,['status'=>'processing','attempts'=>$attempt,'worker_id'=>$worker,'lease_until'=>$this->now()+CDCA_C2_Limits::get('lease_seconds'),'lease_hash'=>hash('sha256',$this->config->leaseToken($worker,$id,$lease,$attempt,$request->claim_id)),'revision'=>$revision,'updated'=>$this->now()]);
        $leaseMeta=['parent_revision'=>$revision,'lease_id'=>$lease,'claim_id'=>$request->claim_id,'started'=>$this->now(),'deadline'=>$this->now()+CDCA_C2_Limits::get('attempt_deadline_seconds')];if($this->schema->protocol()==='2.5'){$leaseMeta['input_profile']=$profile;}$this->update('c2_jobs',$leaseMeta,['job_id'=>$id]);
        $j=$this->read($id);$m=$this->meta($id);$job=$this->wireJob($j,$m);CDCA_C2_Error::need(strlen(CDCA_C2_JSON::canonical($job))<=CDCA_C2_Limits::get('job_bytes'),'JOB_TOO_LARGE');
        $this->sourceGuards[]=[$j,$m,false];
        // Historical ordinal never resets. The wire/budget counter above remains 1..3.
        // An owner retry preserves this snapshot and all existing attempt rows.
        $ordinal=1+(int)$this->db->get_var($this->db->prepare("SELECT MAX(attempt) FROM {$this->p}c2_attempts WHERE job_id=%d AND snapshot_revision=%d",$id,$m['snapshot_revision']));
        CDCA_C2_Error::need(!$this->db->last_error,'DATABASE_UNAVAILABLE');
        $this->insert('c2_attempts',['lease_id'=>$lease,'job_id'=>$id,'snapshot_revision'=>$m['snapshot_revision'],'attempt'=>$ordinal,'worker_id'=>$worker,'started'=>$this->now(),'closed'=>0,'outcome'=>'']);
        $this->saveReceipt($worker,'claim',$request->claim_id,$body,CDCA_C2_JSON::object(['job_id'=>$id,'lease_id'=>$lease,'worker_version'=>$request->worker_version??'']),$id,CDCA_C2_Limits::get('receipt_seconds'));$this->event($id,'c2_claimed','queued','processing',$worker);
        return CDCA_C2_JSON::object(['control'=>$this->control(),'job'=>$job]);
    }
    private function leased(string $worker,stdClass $identity): array {
        try{$j=$this->read($identity->job_id,true);}catch(CDCA_Error $e){if($e->getMessage()==='job_missing'){throw new CDCA_C2_Error('STALE_LEASE');}throw $e;}$m=$this->meta($identity->job_id);
        CDCA_C2_Error::need($j['status']==='processing'&&$j['worker_id']===$worker&&$m['lease_id']===$identity->lease_id&&(int)$j['attempts']===$identity->attempt&&(int)$j['revision']===(int)$m['parent_revision']&&(int)$j['lease_until']>$this->now()&&(int)$m['deadline']>$this->now()&&hash_equals($j['lease_hash'],hash('sha256',$identity->lease_token)),'STALE_LEASE');
        $brief=$this->input($m)->brief->schema??'';CDCA_C2_Error::need($brief==='cyberdat-content-worker-brief/'.$this->schema->protocol()||$this->schema->protocol()==='2.5'&&$brief===CDCA_C2_Investigation::BRIEF,'UNSUPPORTED_PROTOCOL');
        CDCA_C2_Error::need(hash_equals($m['input_hash'],$identity->input_sha256),'INPUT_CHANGED');return [$j,$m];
    }
    public function heartbeatV2(string $worker,stdClass $r): stdClass {
        $body=CDCA_C2_JSON::object(['identity'=>$r->identity,'phase'=>$r->phase]);$old=$this->receipt($worker,'heartbeat',$r->request_id,$body);if($old){return $old;}
        [$j,$m]=$this->leased($worker,$r->identity);$until=min($this->now()+CDCA_C2_Limits::get('lease_seconds'),(int)$m['deadline']);$this->write((int)$j['id'],['lease_until'=>$until]);
        $ack=CDCA_C2_JSON::object(['lease_id'=>$m['lease_id'],'expires_at'=>gmdate('Y-m-d\TH:i:s\Z',$until),'attempt_deadline'=>gmdate('Y-m-d\TH:i:s\Z',(int)$m['deadline']),'control'=>$this->control()]);$this->saveReceipt($worker,'heartbeat',$r->request_id,$body,$ack,(int)$j['id'],CDCA_C2_Limits::get('receipt_seconds'));return $ack;
    }
    private function finishFailure(array $j,array $m,string $code,bool $retry,string $actor): stdClass {
        $n=(int)$j['attempts'];$review=!$retry||$n>=CDCA_C2_Limits::get('attempts');$next=$review?null:$this->now()+min(CDCA_C2_Limits::get('backoff_max_seconds'),CDCA_C2_Limits::get('backoff_seconds')*2**$n);$rev=(int)$j['revision']+1;$id=(int)$j['id'];
        $this->write($id,['status'=>'queued','lease_until'=>0,'lease_hash'=>'','worker_id'=>'','last_error'=>$review?'c2_needs_human_review':$code,'next_attempt'=>$next??0,'revision'=>$rev,'updated'=>$this->now()]);$this->update('c2_jobs',['parent_revision'=>$rev,'blocked'=>$review?$code:'','lease_id'=>'','claim_id'=>''],['job_id'=>$id]);$this->update('c2_attempts',['closed'=>$this->now(),'outcome'=>$code],['lease_id'=>$m['lease_id']]);$this->event($id,'c2_attempt_failed','processing','queued',$actor);
        return CDCA_C2_JSON::object(['job_id'=>$id,'state'=>'queued','attempts_used'=>$n,'disposition'=>$review?'needs_human_review':'retry_scheduled','next_attempt_at'=>$next===null?null:gmdate('Y-m-d\TH:i:s\Z',$next),'idempotent'=>false]);
    }
    public function failV2(string $worker,stdClass $r): stdClass {
        $body=CDCA_C2_JSON::object(['identity'=>$r->identity,'failure'=>$r->failure]);$old=$this->receipt($worker,'fail',$r->failure_id,$body);if($old){$old->idempotent=true;return $old;}
        [$j,$m]=$this->leased($worker,$r->identity);if($r->failure->code==='WORKER_INPUT_UNREADABLE'){$ack=$this->unreadableInput($worker,$j,$m,$r->failure);$this->saveReceipt($worker,'fail',$r->failure_id,$body,$ack,(int)$j['id'],null);return $ack;}if($r->failure->code==='LOCAL_STORAGE_FULL'){$this->update('c2_workers',['blocked'=>'LOCAL_STORAGE_FULL','updated'=>$this->now()],['worker_id'=>$worker]);}$retry=in_array($r->failure->code,['MODEL_UNAVAILABLE','MODEL_TIMEOUT','INVALID_MODEL_JSON'],true)||$r->failure->code==='MECHANISM_MISSING'&&(int)$j['attempts']<2;/* one more try, then a person sees the reason */$ack=$this->finishFailure($j,$m,$r->failure->code,$retry,$worker);$this->saveReceipt($worker,'fail',$r->failure_id,$body,$ack,(int)$j['id'],null);return $ack;
    }
    /** Permanent incompatibility records use the existing transactional receipt ledger, not the snapshot. */
    private function inputCompatibilityClause(string $worker,string $version,string $profile=''): string {
        if($this->schema->protocol()!=='2.5'){return '';}
        $versionClause=$version===''?'':$this->db->prepare(" AND BINARY JSON_UNQUOTE(JSON_EXTRACT(r.ack,'$.worker_version'))=BINARY %s",$version);
        $inputHash=$profile===''?'s.input_hash':"COALESCE((SELECT v.input_hash FROM {$this->p}c2_variants v WHERE v.job_id=j.id AND v.snapshot_revision=m.snapshot_revision AND v.profile='group_cve_facts'),IF(LOCATE('\"".CDCA_C2_Investigation::BRIEF."\"',s.input_json)>0,s.input_hash,'not-yet-derived'))";
        return $this->db->prepare(" AND NOT EXISTS (SELECT 1 FROM {$this->p}c2_receipts r WHERE r.operation='input_reject' AND r.job_id=j.id AND r.worker_id=%s AND JSON_UNQUOTE(JSON_EXTRACT(r.ack,'$.input_sha256'))={$inputHash} {$versionClause})",$worker);
    }
    private function unreadableInput(string $worker,array $j,array $m,stdClass $failure): stdClass {
        CDCA_C2_Error::need($this->schema->protocol()==='2.5'&&($failure->stage??'')==='claim'&&($failure->retryable??true)===false&&is_string($failure->worker_version??null)&&preg_match('/^[A-Za-z0-9][A-Za-z0-9._+-]{6,63}$/D',$failure->worker_version),'INVALID_SCHEMA');
        $claimKey=hash('sha256','2.5:'.$worker.':claim:'.$m['claim_id']);
        $claim=$this->row($this->db->prepare("SELECT ack FROM {$this->p}c2_receipts WHERE receipt_key=%s FOR UPDATE",$claimKey));
        $claimed=$claim?json_decode($claim['ack'],false,32,JSON_THROW_ON_ERROR):null;
        CDCA_C2_Error::need($claimed&&($claimed->worker_version??'')===$failure->worker_version&&($claimed->lease_id??'')===$m['lease_id'],'INVALID_SCHEMA');
        $policy=json_decode(file_get_contents($this->schema->directory.'/worker-input-policy.json'),true,16,JSON_THROW_ON_ERROR);
        $count=$this->row($this->db->prepare("SELECT COUNT(*) AS n FROM {$this->p}c2_receipts WHERE operation='input_reject' AND job_id=%d AND created>%d",(int)$j['id'],$this->now()-$policy['window_seconds']));
        $hold=1+(int)$count['n']>=$policy['daily_limit'];$id=(int)$j['id'];$revision=(int)$j['revision']+1;$used=max(0,(int)$j['attempts']-1);
        $this->write($id,['status'=>'queued','attempts'=>$used,'lease_until'=>0,'lease_hash'=>'','worker_id'=>'','last_error'=>$hold?'c2_needs_human_review':'WORKER_INPUT_UNREADABLE','next_attempt'=>0,'revision'=>$revision,'updated'=>$this->now()]);
        $this->update('c2_jobs',['parent_revision'=>$revision,'blocked'=>$hold?$policy['hold_code']:'','lease_id'=>'','claim_id'=>''],['job_id'=>$id]);
        $this->update('c2_attempts',['closed'=>$this->now(),'outcome'=>'WORKER_INPUT_UNREADABLE'],['lease_id'=>$m['lease_id']]);
        $record=CDCA_C2_JSON::object(['input_sha256'=>$m['input_hash'],'snapshot_revision'=>(int)$m['snapshot_revision'],'worker_version'=>$failure->worker_version,'lease_id'=>$m['lease_id'],'hold'=>$hold,'before'=>['status'=>$j['status'],'attempts'=>(int)$j['attempts'],'revision'=>(int)$j['revision']],'after'=>['status'=>'queued','attempts'=>$used,'revision'=>$revision],'reason'=>'WORKER_INPUT_UNREADABLE']);
        $this->saveReceipt($worker,'input_reject',$m['lease_id'],$record,$record,$id,null);
        $this->event($id,$hold?'c2_input_hold':'c2_input_unreadable','processing','queued',$worker);
        return CDCA_C2_JSON::object(['job_id'=>$id,'state'=>'queued','attempts_used'=>$used,'disposition'=>$hold?'hold':'worker_incompatible','next_attempt_at'=>null,'idempotent'=>false]);
    }
    private function checkedSubmission(string $worker,stdClass $r): array {
        [$j,$m]=$this->leased($worker,$r->identity);$this->fresh($j,$m,true);$input=$this->input($m);
        CDCA_C2_Guardrails::healthy($this->schema);
        $this->sourceGuards[]=[$j,$m,true];
        $checks=CDCA_C2_Result::validate($r->result,$input,$m['input_hash'],$this->schema,$this->facts,$this->now(),array_filter([$this->identity['token']??null,$r->identity->lease_token]));
        return [$j,$m,$input,$checks];
    }
    public function validateV2(string $worker,stdClass $r): stdClass {
        CDCA_C2_Error::need(in_array($this->schema->protocol(),['2.3','2.4','2.5'],true),'UNSUPPORTED_PROTOCOL');
        [$j,$m,$input,$checks]=$this->checkedSubmission($worker,$r);
        return CDCA_C2_JSON::object(['job_id'=>(int)$j['id'],'valid'=>true,'server_checks'=>$checks]);
    }
    public function completeV2(string $worker,stdClass $r): stdClass {
        $body=CDCA_C2_JSON::object(['identity'=>$r->identity,'result'=>$r->result]);$old=$this->receipt($worker,'complete',$r->submission_id,$body);if($old){$old->idempotent=true;return $old;}
        [$j,$m,$input,$checks]=$this->checkedSubmission($worker,$r);
        $id=(int)$j['id'];$row=$this->row($this->db->prepare("SELECT MAX(version) AS n FROM {$this->p}versions WHERE job_id=%d",$id));$version=1+(int)($row['n']??0);
        // The worker is told the number among its own versions, never above the ten of the contract; CDCA_C2_Images::prepare() translates it back.
        $own=1+count($this->workerVersions($id));CDCA_C2_Error::need($own<=CDCA_C2_Limits::get('versions'),'CAPACITY_UNAVAILABLE');
        $quality=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-quality/'.$this->schema->protocol(),'input_sha256'=>$m['input_hash'],'evidence_sha256'=>$input->evidence_sha256,'provenance'=>$r->result->provenance,'local_checks'=>$r->result->local_checks,'server_checks'=>$checks,'truth_verified'=>false,'human_review_required'=>true]);
        if(in_array($this->schema->protocol(),['2.4','2.5'],true)){$quality->warnings=$r->result->warnings??[];$terms=array_map([CDCA_C2_Story::class,'norm'],array_merge(CDCA_C2_Story::data('story-policy')['common_terms'],$input->evidence_snapshot->story_support->approved_terms??[]));foreach($quality->warnings as $w){if(in_array(CDCA_C2_Story::norm($w->word),$terms,true)){$w->level='known';}}}
        if(in_array($this->schema->protocol(),['2.3','2.4','2.5'],true)){$quality->worker_id=$worker;$quality->key_id=$this->identity['key'];}
        $this->insert('versions',['job_id'=>$id,'version'=>$version,'submission'=>hash('sha256',$worker.':'.$id.':'.$r->submission_id),'document_hash'=>CDCA_C2_JSON::hash($r->result->document),'document'=>CDCA_C2_JSON::canonical($r->result->document),'quality'=>CDCA_C2_JSON::canonical($quality),'is_mock'=>0,'created'=>$this->now()]);
        $this->write($id,['status'=>'draft_ready','lease_until'=>0,'lease_hash'=>'','revision'=>(int)$j['revision']+1,'updated'=>$this->now()]);$this->update('c2_attempts',['closed'=>$this->now(),'outcome'=>'accepted'],['lease_id'=>$m['lease_id']]);$this->event($id,'c2_draft_saved','processing','draft_ready',$worker);
        $ack=CDCA_C2_JSON::object(['job_id'=>$id,'submission_id'=>$r->submission_id,'version'=>$own,'result_sha256'=>CDCA_C2_JSON::hash($r->result),'state'=>'draft_ready','idempotent'=>false,'server_checks'=>$checks]);$this->saveReceipt($worker,'complete',$r->submission_id,$body,$ack,$id,null);return $ack;
    }
    /** An authenticated active lease only; invalid content and worker-reported errors cannot call this path. */
    public function systemFailureV2(string $worker,stdClass $identity,string $reason): void {
        [$j,$m]=$this->leased($worker,$identity);$id=(int)$j['id'];$revision=(int)$j['revision']+1;
        $reason=in_array($reason,['INTERNAL_ERROR','CONTRACT_DRIFT'],true)?$reason:'INTERNAL_ERROR';
        $this->write($id,['status'=>'system_error','attempts'=>max(0,(int)$j['attempts']-1),'lease_until'=>0,'lease_hash'=>'','worker_id'=>'','last_error'=>'system_error','revision'=>$revision,'updated'=>$this->now()]);
        $this->update('c2_jobs',['parent_revision'=>$revision,'blocked'=>'SYSTEM_ERROR:'.CDCA_C2_Guardrails::build(),'lease_id'=>'','claim_id'=>''],['job_id'=>$id]);
        $this->update('c2_attempts',['closed'=>$this->now(),'outcome'=>'system_error'],['lease_id'=>$m['lease_id']]);
        $this->event($id,'c2_system_error','processing','system_error','system:'.$reason);
    }
    /** Requeue only on a changed validator build; create a new immutable snapshot to preserve attempt uniqueness. */
    public function recoverSystemErrorsV2(): void {
        if(!in_array($this->schema->protocol(),['2.3','2.4','2.5'],true)){return;}
        CDCA_C2_Guardrails::healthy($this->schema);$build=CDCA_C2_Guardrails::build();
        $rows=$this->rows("SELECT j.id FROM {$this->p}jobs j JOIN {$this->p}c2_jobs m ON m.job_id=j.id WHERE j.status='system_error' AND j.is_test=0 AND m.blocked LIKE 'SYSTEM_ERROR:%' ORDER BY j.id LIMIT 20");
        foreach($rows as $row){try{$this->tx(function()use($row,$build){
            $id=(int)$row['id'];$j=$this->read($id,true);$m=$this->meta($id);
            if($j['status']!=='system_error'||$m['blocked']==='SYSTEM_ERROR:'.$build){return;}
            $this->fresh($j,$m);$input=$this->input($m);$revision=(int)$j['revision']+1;$input->revision=$revision;
            $private=json_decode($m['legacy_brief'],true,32,JSON_THROW_ON_ERROR);$fixture=defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&($private['__c2_isolated_fixture']??false)===true;
            $this->write($id,['status'=>'queued','revision'=>$revision,'last_error'=>'','next_attempt'=>0,'updated'=>$this->now()]);
            $this->freeze($id,$input,$m['brief_hash'],'system:validator-fixed',$fixture,$private['c2_scope_audit']??null);
            $this->event($id,'c2_system_error_recovered','system_error','queued','system');
        });}catch(CDCA_C2_Error $error){
            if($error->getMessage()!=='INPUT_CHANGED'){throw $error;}
            $this->tx(function()use($row){$id=(int)$row['id'];$j=$this->read($id,true);if($j['status']!=='system_error'){return;}$this->update('c2_jobs',['blocked'=>'INPUT_CHANGED'],['job_id'=>$id]);$this->write($id,['last_error'=>'c2_needs_human_review','updated'=>$this->now()]);$this->event($id,'c2_system_error_evidence_changed','system_error','system_error','system');});
        }}
    }
    /** Image infrastructure is a phase error; an already accepted text/version is immutable. */
    public function imageInfrastructureFailureV2(string $worker,string $key,?array $context,string $reason): void {
        if($context===null){return;}$id=(int)$context['job_id'];$j=$this->read($id,true);
        $v=$this->row($this->db->prepare("SELECT version,quality FROM {$this->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1 FOR UPDATE",$id));$q=$v?json_decode($v['quality'],true):[];
        // The owner corrected the text meanwhile: the pictures still belong to the version of the worker.
        if(isset($q['owner_version']['images'])){$v=$this->row($this->db->prepare("SELECT version,quality FROM {$this->p}versions WHERE job_id=%d AND version=%d",$id,$q['owner_version']['images']['version']));$q=$v?json_decode($v['quality'],true):[];}
        CDCA_C2_Error::need(in_array($j['status'],['draft_ready','in_review'],true)&&$v&&(int)$v['version']===(int)$context['draft_version']&&($q['worker_id']??null)===$worker&&($q['key_id']??null)===$key,'WORKER_FORBIDDEN');
        $reason=in_array($reason,['IMAGE_STORAGE_UNAVAILABLE','IMAGE_SANITIZER_UNAVAILABLE'],true)?$reason:'IMAGE_STORAGE_UNAVAILABLE';$code='image_system_error:'.$reason;
        if($j['last_error']!==$code){$this->write($id,['last_error'=>$code]);$this->event($id,'c2_image_system_error',$j['status'],$j['status'],'system:'.$reason);}
    }
    public function imageInfrastructureRecoveredV2(string $worker,string $key,?array $context): void {
        if($context===null){return;}$id=(int)$context['job_id'];$j=$this->read($id,true);
        if(str_starts_with($j['last_error'],'image_system_error:')){$this->write($id,['last_error'=>'']);$this->event($id,'c2_image_system_recovered',$j['status'],$j['status'],$worker);}
    }
    public function rejectionV2(string $worker,stdClass $identity,string $code): void {
        // Called only with a schema-valid identity and a closed 422 error code; no rejected body here.
        $error=new CDCA_C2_Error($code);CDCA_C2_Error::need($error->http===422,'INVALID_SCHEMA');
        [$j]=$this->leased($worker,$identity);$this->event((int)$j['id'],'c2_qc_'.$code,'processing','processing',$worker);
    }
    public function statusV2(string $worker,array $key): stdClass {
        $row=$this->row($this->db->prepare("SELECT j.id,j.lease_until,m.lease_id FROM {$this->p}jobs j JOIN {$this->p}c2_jobs m ON m.job_id=j.id WHERE j.worker_id=%s AND j.status='processing' AND j.lease_until>%d LIMIT 1",$worker,$this->now()));
        $extra=$this->schema->protocol()==='2.2'?['context_revision'=>'c2-context/1','document_revision'=>'3','caps_revision'=>'c2-caps/2']:[];
        if(in_array($this->schema->protocol(),['2.3','2.4','2.5'],true)){$extra=['context_revision'=>'c2-context/2','document_revision'=>$this->schema->protocol()==='2.5'?'6':($this->schema->protocol()==='2.4'?'5':'4'),'caps_revision'=>'c2-caps/2','context_release_id'=>CDCA_C2_Context31::RELEASE,'context_release_sha256'=>CDCA_C2_Context31::MANIFEST_SHA256,'illustrations_policy'=>$this->imagePolicy];}
        return CDCA_C2_JSON::object(array_merge($extra,['server_time'=>gmdate('Y-m-d\TH:i:s\Z',$this->now()),'supported_protocols'=>[$this->schema->protocol()],'facts_policy'=>$this->schema->factsPolicy(),'control'=>$this->control(),'worker_last_seen'=>gmdate('Y-m-d\TH:i:s\Z',$this->now()),'key_expires_at'=>gmdate('Y-m-d\TH:i:s\Z',(int)$key['expires_at']),'current_lease'=>$row?['job_id'=>(int)$row['id'],'lease_id'=>$row['lease_id'],'expires_at'=>gmdate('Y-m-d\TH:i:s\Z',(int)$row['lease_until'])]:null]));
    }
}
