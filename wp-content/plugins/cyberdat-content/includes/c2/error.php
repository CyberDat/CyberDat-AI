<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/limits.php';

final class CDCA_C2_Error extends RuntimeException {
    public readonly int $http;
    public readonly bool $retryable;
    public readonly ?string $field;
    public readonly ?string $claim;
    public readonly ?string $role;
    public function __construct(string $code,?string $field=null,?string $claim=null,?string $role=null) {
        // Bounded machine identifiers only; never carry rejected prose, credentials or arbitrary URLs.
        $this->field=$field!==null&&strlen($field)<=250&&preg_match('#^/[A-Za-z0-9_./~\-]*$#D',$field)?$field:null;
        $this->claim=$claim!==null&&preg_match('/^[a-z_]{1,40}$/D',$claim)?$claim:null;
        $this->role=$role!==null&&preg_match('/^[a-z_]{1,40}$/D',$role)?$role:null;
        $groups = CDCA_C2_Limits::policy()['errors'];
        $status=500;
        foreach ($groups as $s=>$codes) { if (in_array($code,$codes,true)) { $status=(int)$s; break; } }
        if ($status===500) { $code='INTERNAL_ERROR'; }
        $this->http=$status; $this->retryable=in_array($status,[429,503],true);
        parent::__construct($code);
    }
    public static function need(bool $ok,string $code): void { if (!$ok) { throw new self($code); } }
    public function safeMessage(): string {
        return match($this->http) {
            400 => $this->getMessage()==='INVALID_JSON'?'Invalid JSON.':'Request does not match schema.',
            401 => 'Authentication required.',403 => 'Worker access denied.',405 => 'POST required.',
            409 => 'Job identity or state conflict.',413 => 'Payload exceeds limit.',
            415 => 'UTF-8 JSON required.',422 => 'Content validation failed.',
            426 => 'Unsupported protocol revision.',429 => 'Request rate limit reached.',
            503 => 'Service temporarily unavailable.',default => 'Internal operation failed.',
        };
    }
}

/** Bounded internal phase only, never raw exception text or rejected pixels. */
final class CDCA_C2_Image_Infrastructure extends RuntimeException {
    public function __construct(public readonly string $reason){parent::__construct(in_array($reason,['IMAGE_STORAGE_UNAVAILABLE','IMAGE_SANITIZER_UNAVAILABLE'],true)?$reason:'IMAGE_STORAGE_UNAVAILABLE');}
}
