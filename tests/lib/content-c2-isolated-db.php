<?php
/** Minimal wpdb adapter against a disposable Unix-socket MariaDB, never the WordPress database. */
declare(strict_types=1);
final class C2_Test_DB {
    public mysqli $conn;public string $prefix='c2fixture_';public string $last_error='';public int $insert_id=0;public array $writes=[];public ?string $breakOn=null;private bool $quiet=true;
    public function __construct(){
        $socket=getenv('CDCA_C2_TEST_SOCKET');
        if(!$socket||!str_starts_with($socket,'/home/cyberdat/cyberdat-deploy/content-c2-build-runtime/')&&!str_starts_with($socket,'/tmp/cyberdat-c2-ci/')){throw new RuntimeException('Explicit isolated test socket required.');}
        mysqli_report(MYSQLI_REPORT_OFF);$this->conn=new mysqli('localhost','root','','',0,$socket);if($this->conn->connect_errno){throw new RuntimeException('Isolated test server unavailable.');}
        $this->conn->query('CREATE DATABASE IF NOT EXISTS cdca_c2_isolated CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');$this->conn->select_db('cdca_c2_isolated');$this->conn->set_charset('utf8mb4');
    }
    public function suppress_errors($v){$old=$this->quiet;$this->quiet=$v;return $old;}
    public function prepare($sql,...$args){if(count($args)===1&&is_array($args[0])){$args=$args[0];}$i=0;return preg_replace_callback('/%[sdf]/',function($m)use(&$i,$args){$v=$args[$i++];return match($m[0]){'%d'=>(string)(int)$v,'%f'=>(string)(float)$v,default=>"'".$this->conn->real_escape_string((string)$v)."'"};},$sql);}
    public function query($sql){$this->last_error='';if($this->breakOn!==null&&str_contains($sql,$this->breakOn)){$this->last_error='synthetic database error';$this->breakOn=null;return false;}$r=$this->conn->query($sql);if($r===false){$this->last_error=$this->conn->error;return false;}$this->insert_id=$this->conn->insert_id;return $r instanceof mysqli_result?$r:$this->conn->affected_rows;}
    public function get_row($sql,$mode=null){$r=$this->query($sql);return $r instanceof mysqli_result?($r->fetch_assoc()?:null):null;}
    public function get_results($sql,$mode=null){$r=$this->query($sql);return $r instanceof mysqli_result?$r->fetch_all(MYSQLI_ASSOC):[];}
    public function get_var($sql){$r=$this->query($sql);return $r instanceof mysqli_result?($r->fetch_row()[0]??null):null;}
    public function insert($table,$data){$this->writes[]=['table'=>$table,'data'=>$data];$cols=implode(',',array_map(fn($x)=>'`'.$x.'`',array_keys($data)));$values=implode(',',array_map(fn($v)=>$v===null?'NULL':$this->prepare('%s',$v),array_values($data)));return $this->query("INSERT INTO `$table` ($cols) VALUES ($values)");}
    public function update($table,$data,$where){$this->writes[]=['table'=>$table,'data'=>$data];$sql=fn($a)=>implode(' AND ',array_map(fn($k)=>'`'.$k.'`='.($a[$k]===null?'NULL':$this->prepare('%s',$a[$k])),array_keys($a)));$set=implode(',',array_map(fn($k)=>'`'.$k.'`='.($data[$k]===null?'NULL':$this->prepare('%s',$data[$k])),array_keys($data)));return $this->query("UPDATE `$table` SET $set WHERE ".$sql($where));}
    public function get_charset_collate(){return 'DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin';}
    public function esc_like($v){return addcslashes($v,'_%\\');}
}
