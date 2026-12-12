<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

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
        $groups = [
            400 => ['INVALID_JSON','INVALID_SCHEMA'],
            401 => ['AUTH_REQUIRED'],
            403 => ['EDITOR_FORBIDDEN','WORKER_FORBIDDEN','KEY_EXPIRED','KEY_REVOKED','KEY_EXPIRING'],
            405 => ['METHOD_NOT_ALLOWED'],
            410 => ['IMAGE_BATCH_EXPIRED'],
            507 => ['IMAGE_STORAGE_CAPACITY'],
            409 => ['DRAFT_NOT_READY','IMAGE_SLOT_CONFLICT','STALE_LEASE','INPUT_CHANGED','IDEMPOTENCY_CONFLICT','ACTIVE_JOB_EXISTS'],
            413 => ['IMAGE_SIZE','REQUEST_TOO_LARGE','JOB_TOO_LARGE','RESULT_TOO_LARGE'],
            415 => ['IMAGE_MIME','UNSUPPORTED_MEDIA_TYPE'],
            422 => ['RELATED_CVE_NOT_IN_EVIDENCE','RELATED_CVE_SCOPE','SOURCE_ORIGIN_INVALID','IMAGE_HASH','IMAGE_DIMENSIONS','IMAGE_METADATA','IMAGE_ANIMATION','IMAGE_DECODE','ALT_UNSUPPORTED','ILLUSTRATION_REQUIRED','ILLUSTRATION_NOT_READY','CONTEXT_REQUIRED','CONTEXT_INTEGRITY','CONTEXT_PRODUCT_MISMATCH','CONTEXT_SCOPE_DENIED','CITATION_NUMBERING','CITATION_UNKNOWN','CITATION_SYNTAX','CITATION_UNBOUND','COVER_CITATION_IN_TEXT','BINDING_ON_CITATION','FIELD_TEXT_INVALID','STYLE_HEADLINE','STYLE_NOW','STYLE_DEK','STYLE_REPEATED_ATTRIBUTION','STYLE_SUPPLIER','STYLE_HYPOTHETICAL','STYLE_EMPTY_PHRASE','STYLE_UNKNOWN_WORLD_ASSERTION','FORMAT_GATE','COVER_HINT_UNSUPPORTED','TARGET_MISMATCH','KEY_FACT_STATUS_MISMATCH','KEY_FACT_PRODUCT_MISMATCH','KEY_FACT_CWE_MISMATCH','ATTRIBUTION_FIELD','ATTRIBUTION_ROLE','ATTRIBUTION_MISSING','SUPPORT_UNKNOWN','ATTACK_STEP_UNSUPPORTED','AFFECTED_ROW_NOT_LITERAL','FIX_SUMMARY_NOT_LITERAL','CLOUD_ACTION_UNSUPPORTED','EVIDENCE_INSUFFICIENT','FACT_NOT_IN_EVIDENCE','FACT_AMBIGUOUS','UNSUPPORTED_FACT_FORMAT','UNBOUND_FACT','UNKNOWN_NAME','ILLUSTRATION_DISABLED','MODEL_NOT_ALLOWED','INVALID_PROVENANCE','ACTIVE_CONTENT','CREDENTIAL_LIKE_TEXT'],
            426 => ['UNSUPPORTED_PROTOCOL'],429 => ['RATE_LIMITED'],
            503 => ['CAPACITY_UNAVAILABLE','DATABASE_UNAVAILABLE'],500 => ['INTERNAL_ERROR'],
        ];
        $status=500;
        foreach ($groups as $s=>$codes) { if (in_array($code,$codes,true)) { $status=$s; break; } }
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
