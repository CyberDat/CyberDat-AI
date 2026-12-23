<?php
/** Built-in guidance and complete synthetic freeze checks; isolated SQL only. */
declare(strict_types=1);
define('ABSPATH', '/isolated-content-c2/');
define('ARRAY_A', 'ARRAY_A');
define('CDCA_C2_ISOLATED_TEST', true);
require __DIR__ . '/lib/content-c2-isolated-db.php';
$plugin = __DIR__ . '/../wp-content/plugins/cyberdat-content';
foreach (['contracts', 'evidence', 'store'] as $m) { require $plugin . '/includes/' . $m . '.php'; }
foreach (['error', 'json', 'unicode', 'schema', 'facts', 'config', 'snapshot', 'input', 'store'] as $m) {
    require $plugin . '/includes/c2/' . $m . '.php';
}
$cycle = json_decode(file_get_contents(__DIR__ . '/../schemas/content-agent-c2/examples.cycle.json'));
require __DIR__.'/lib/content-c2-prepared-fixture.php';
$schema = new CDCA_C2_Schema();
$facts = new CDCA_C2_Facts($schema->caps());
$db = new C2_Test_DB();
$prefix = 'c2templates_';
$config = new CDCA_C2_Config(['enabled' => true, 'origin' => 'https://staging.cyberdat.eu',
    'basic_user' => 'synthetic-template-worker', 'lease_secret' => str_repeat('0', 64),
    'models' => array_map(static fn($v) => (array)$v, $cycle->claim_response->job->input->generation->allowed_models)]);
$now = strtotime('2026-11-28T15:00:00Z');
$store = new CDCA_C2_Store($config, $schema, $facts, $db, $prefix, static fn() => $now, static fn() => true);
$tables = ['jobs', 'versions', 'events', 'agents', 'c2_workers', 'c2_keys', 'c2_control',
    'c2_jobs', 'c2_snapshots', 'c2_attempts', 'c2_receipts','c2_variants'];
$checks = [];
function templateCheck(string $name, bool $pass): void {
    global $checks;
    $checks[$name] = $pass;
    if (!$pass) { throw new RuntimeException('FAIL ' . $name); }
}
try {
    foreach ($tables as $t) { $db->query('DROP TABLE IF EXISTS ' . $prefix . $t); }
    foreach (array_merge(CDCA_Store::schemas($prefix, $db->get_charset_collate()),
                        CDCA_C2_Store::c2Schemas($prefix, $db->get_charset_collate())) as $ddl) {
        if ($db->query($ddl) === false) { throw new RuntimeException('Synthetic schema setup failed.'); }
    }
    templateCheck('exact-existing-template-set', array_keys(cdca_templates()) === ['news', 'threat', 'vulnerability', 'paper', 'ai']);
    $source = $cycle->claim_response->job->input->evidence_snapshot->sources[0];
    $legacySource = ['id' => 'S1', 'research_item_id' => 1, 'source' => 'nvd',
        'url' => 'https://example.com/synthetic-advisory', 'publisher' => $source->publisher, 'title' => $source->title,
        'authors' => [], 'published' => $source->published_at, 'source_updated' => null,
        'content_hash' => $source->content_sha256, 'summary' => $source->fragments[0]->text,
        'cves' => ['CVE-2026-12345'], 'cwe' => ['CWE-79'], 'cvss' => null,
        'last_seen' => '2026-11-28 15:00:00', 'kev_confirmed' => false,
        'content' => ['level' => 'summary', 'content_truncated' => false]];
    $evidence = ['subject' => 'VectorGate advisory', 'research_item' => 1,
        'sources' => [$legacySource], 'fragments' => cdca_fragments([$legacySource])];
    $annotations = [
        ['source_id' => 'S1', 'pointer' => '/sources/0/publisher', 'start' => 0,
         'end' => mb_strlen($source->publisher), 'kind' => 'name', 'name_type' => 'company'],
        ['source_id' => 'S1', 'pointer' => '/sources/0/title', 'start' => 0,
         'end' => mb_strlen('VectorGate'), 'kind' => 'name', 'name_type' => 'product'],
    ];
    $id = 0;
    foreach (cdca_templates() as $template => $label) {
        foreach (cdca_template_guidance($template) as $i => $text) {
            // Built-in generic directions must work with no source-name allowances.
            $facts->checkField($text, []);
            templateCheck($template . '-guidance-' . $i, true);
        }
        $brief = cdca_brief($evidence, $template, false);
        $expectedAutomaticGate = in_array($template, ['news', 'vulnerability'], true);
        templateCheck($template . '-automatic-gate-unchanged',
            $brief['sufficiency']['generation_allowed'] === $expectedAutomaticGate);
        if (!$expectedAutomaticGate) {
            // An expressly approved synthetic scope tests the C2 builder/freeze for
            // every schema-supported type; it does not enable these live gates.
            $brief['sufficiency'] = ['generation_allowed' => true, 'allowed_format' => 'human_scoped_analysis'];
        }
        ++$id;
        $db->insert($prefix . 'jobs', ['id' => $id, 'job_key' => hash('sha256', 'synthetic-' . $template),
            'topic_id' => hash('sha256', 'synthetic-topic-' . $template), 'source_hash' => hash('sha256', 'synthetic-source'),
            'brief' => cdca_json($brief), 'template' => $template, 'status' => 'queued', 'is_test' => 0,
            'created' => $now, 'updated' => $now]);
        $job = $store->read($id);
        [$prepared,$preparedAnnotations]=c2_prepared_fixture($brief,$annotations);
        $input = CDCA_C2_Input::build($job, $prepared, $config, $schema, $facts,
            '00000000-0000-4000-8000-' . str_pad((string)$id, 12, '0', STR_PAD_LEFT), $now, $preparedAnnotations);
        $store->freeze($id, $input, cdca_hash($brief), 'synthetic-template-review', true);
        templateCheck($template . '-snapshot-frozen',
            (int)$db->get_var('SELECT COUNT(*) FROM ' . $prefix . 'c2_snapshots WHERE job_id=' . $id) === 1);
        templateCheck($template . '-wire-type-and-guidance-preserved',
            $input->brief->article_type === $template && array_slice($input->brief->editorial_guidance,0,count(cdca_template_guidance($template))) === cdca_template_guidance($template));
    }
    foreach (['named', 'called', 'vendor', 'company', 'product', 'researcher'] as $marker) {
        $code = null;
        try { $facts->checkField('The ' . $marker . ' quillstack is mentioned.', []); }
        catch (CDCA_C2_Error $e) { $code = $e->getMessage(); }
        templateCheck('unsupported-name-after-' . $marker . '-still-rejected', $code === 'UNKNOWN_NAME');
    }
    foreach (['A report mentions Quillstack.', 'An unknown ABCXYZ appears.'] as $i => $text) {
        $code = null;
        try { $facts->checkField($text, []); }
        catch (CDCA_C2_Error $e) { $code = $e->getMessage(); }
        templateCheck('unsupported-capitalization-' . $i . '-still-rejected', $code === 'UNKNOWN_NAME');
    }
    echo json_encode(['pass' => count(array_filter($checks)), 'total' => count($checks),
        'checks' => $checks, 'synthetic_frozen_templates' => array_keys(cdca_templates()),
        'live_gate_policy_changed' => false], JSON_PRETTY_PRINT), "\n";
} finally {
    foreach ($tables as $t) { $db->query('DROP TABLE IF EXISTS ' . $prefix . $t); }
}
