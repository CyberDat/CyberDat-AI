<?php
/** Test-only lifecycle writer, installed under the archive guard's existing isolated-test path. */
class CyberDat_Archive_Guard {
 public static function temporary($dir){if(!is_dir($dir)||is_link($dir)||str_starts_with($dir,'/var/lib/')){throw new RuntimeException('archive_test_directory');}return new self();}
 public function created($p){if(filesize($p)!==0){throw new RuntimeException('archive_new_file');}}
 public function write($out,$line){return gzwrite($out,$line);}
 public function finish($p,$proof){if(!hash_equals(hash_file('sha256',$p),$proof['sha256'])){throw new RuntimeException('archive_checksum');}}
}
