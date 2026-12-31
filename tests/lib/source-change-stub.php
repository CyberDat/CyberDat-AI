<?php
// The tests that say "Research is as it was" themselves (their own cdca_research_current) say the same to the comparison of the approval.
class CDCA_Source_Refused extends CDCA_Error {}
final class CDCA_Source_Change {
 public static function state($s,$job,$snapshot=null): string {return 'same';}
 public static function look($s,$job,$version=null,$rows=true): array {return ['refused'=>'','rows'=>[]];}
 public static function approve($s,$job): void {}
 public static function note(array $look): string {return '';}
}
