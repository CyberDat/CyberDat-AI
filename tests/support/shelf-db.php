<?php
/** Minimal mysqli adapter for isolated integration tests only. Never boot WordPress or read wp-config. */
class Shelf_DB {
 public $prefix='shelf_';public $last_error='';public $insert_id=0;public $dbh;
 function __construct(){mysqli_report(MYSQLI_REPORT_OFF);$this->dbh=new mysqli(getenv('SHELF_DB_HOST')?:'localhost',getenv('SHELF_DB_USER')?:'root',getenv('SHELF_DB_PASSWORD')?:'',getenv('SHELF_DB_NAME')?:'shelf_test',(int)(getenv('SHELF_DB_PORT')?:3306),getenv('SHELF_DB_SOCKET')?:null);if($this->dbh->connect_errno){throw new RuntimeException('test_db_connect');}$this->dbh->set_charset('utf8mb4');}
 function query($sql){$this->last_error='';$r=$this->dbh->query($sql);if($r===false){$this->last_error=$this->dbh->error;} $this->insert_id=$this->dbh->insert_id;return $r instanceof mysqli_result?$r:($r===false?false:$this->dbh->affected_rows);}
 function get_results($sql,$mode=null){$r=$this->query($sql);return $r instanceof mysqli_result?$r->fetch_all(MYSQLI_ASSOC):[];}
 function get_row($sql,$mode=null){return $this->get_results($sql,$mode)[0]??null;}
 function get_var($sql){$r=$this->get_row($sql);return $r?array_values($r)[0]:null;}
 function get_col($sql){return array_map(fn($r)=>array_values($r)[0],$this->get_results($sql));}
 function suppress_errors($v){return false;}
 function esc_like($s){return addcslashes($s,'_%\\');}
 function prepare($sql,...$args){if(count($args)===1&&is_array($args[0])){$args=$args[0];}$i=0;return preg_replace_callback('/%(?:s|d|f|%)/',function($m)use(&$i,$args){if($m[0]==='%%'){return '%';}$v=$args[$i++];if($m[0]==='%d'){return (string)(int)$v;}if($m[0]==='%f'){return (string)(float)$v;}return "'".$this->dbh->real_escape_string((string)$v)."'";},$sql);}
 function insert($t,$row){$cols=array_keys($row);$values=array_map(fn($v)=>$v===null?'NULL':$this->prepare('%s',$v),array_values($row));return $this->query("INSERT INTO $t (`".implode('`,`',$cols)."`) VALUES (".implode(',',$values).")");}
 function update($t,$row,$where){$set=[];$conditions=[];foreach($row as $k=>$v){$set[]="`$k`=".($v===null?'NULL':$this->prepare('%s',$v));}foreach($where as $k=>$v){$conditions[]=$this->prepare("`$k`=%s",$v);}return $this->query("UPDATE $t SET ".implode(',',$set).' WHERE '.implode(' AND ',$conditions));}
}
