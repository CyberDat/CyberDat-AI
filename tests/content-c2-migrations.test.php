<?php
/** Actual WordPress dbDelta and disposable MariaDB only; no WordPress bootstrap. */
declare(strict_types=1);
define('ABSPATH', '/isolated-content-c2/');
define('ARRAY_A', 'ARRAY_A');
require __DIR__ . '/lib/content-c2-isolated-db.php';
$plugin = __DIR__ . '/../wp-content/plugins/cyberdat-content';
require $plugin . '/includes/contracts.php';
require $plugin . '/includes/store.php';
require $plugin . '/includes/c2/store.php';

// Read the unmodified upstream implementation, pinned to the installed WP version.
// This does not substitute a reimplementation of dbDelta's SQL parser.
$upgrade = getenv('CDCA_C2_TEST_WP_UPGRADE');
if (!$upgrade || !is_file($upgrade)
    || hash_file('sha256', $upgrade) !== '0d1d0e6e9c135452641b5a518ba41f6907e67ac668d27d5e38690f53e846527e') {
    throw new RuntimeException('Pinned WordPress 7.1.4 upgrade.php required.');
}
$source = file_get_contents($upgrade);
$begin = strpos($source, 'function dbDelta(');
$end = strpos($source, "\n}\n", $begin);
if ($begin === false || $end === false) {
    throw new RuntimeException('WordPress dbDelta boundary missing.');
}
function apply_filters($name, $value) { return $value; }
eval(substr($source, $begin, $end + 2 - $begin));

$expected = json_decode(file_get_contents(__DIR__ . '/fixtures/content-c2-schema.expected.json'), true, 64, JSON_THROW_ON_ERROR);
final class C2_Migration_DB {
    public array $statements = [];
    public array $errors = [];
    private C2_Test_DB $db;
    public function __construct() { $this->db = new C2_Test_DB(); }
    public function tables($scope) { return []; }
    public function db_version() { return $this->db->conn->server_info; }
    public function db_server_info() { return $this->db->conn->server_info; }
    public function suppress_errors($quiet = true) { return $this->db->suppress_errors($quiet); }
    public function insert($table, $data) { return $this->db->insert($table, $data); }
    public function get_results($sql, $mode = null) {
        $rows = $this->db->get_results($sql, ARRAY_A);
        return $mode === ARRAY_A ? $rows : array_map(static fn($r) => (object)$r, $rows);
    }
    public function query($sql) {
        $this->statements[] = $sql;
        $r = $this->db->query($sql);
        if ($r === false) { $this->errors[] = $this->db->last_error; }
        return $r;
    }
}
$wpdb = new C2_Migration_DB();
$prefix = 'c2migration_';
$tables = array_keys($expected['tables']);
$checks = [];
function checkMigration(string $name, bool $pass): void {
    global $checks;
    $checks[$name] = $pass;
    if (!$pass) { throw new RuntimeException('FAIL ' . $name); }
}
function migrationSchema(): array {
    global $wpdb, $tables, $prefix;
    $schema = [];
    foreach ($tables as $t) {
        $name = $prefix . 'c2_' . $t;
        $columns = $wpdb->get_results('SHOW FULL COLUMNS FROM ' . $name, ARRAY_A);
        foreach ($columns as &$c) { unset($c['Privileges']); }
        unset($c);
        $indexes = $wpdb->get_results('SHOW INDEX FROM ' . $name, ARRAY_A);
        foreach ($indexes as &$i) {
            $i = array_intersect_key($i, array_flip(['Non_unique', 'Key_name', 'Seq_in_index',
                'Column_name', 'Collation', 'Sub_part', 'Null', 'Index_type']));
        }
        unset($i);
        $schema[$t] = ['columns' => $columns, 'indexes' => $indexes];
    }
    return $schema;
}
function migrationRows(): array {
    global $wpdb, $tables, $prefix;
    $rows = [];
    foreach ($tables as $t) {
        $rows[$t] = $wpdb->get_results('SELECT * FROM ' . $prefix . 'c2_' . $t, ARRAY_A);
    }
    return $rows;
}
try {
    foreach ($tables as $t) { $wpdb->query('DROP TABLE IF EXISTS ' . $prefix . 'c2_' . $t); }
    $schemas = CDCA_C2_Store::c2Schemas($prefix, $expected['charset']);
    $created = [];
    // Missing-table DESCRIBE errors are expected on a clean dbDelta invocation.
    foreach ($schemas as $ddl) { $created = array_merge($created, dbDelta($ddl)); }
    checkMigration('clean-install-seven-tables', count($created) === 7);
    checkMigration('field-by-field-and-index-schema-equals-baseline', migrationSchema() === $expected['tables']);
    foreach ($expected['tables'] as $t => $definition) {
        $row = [];
        foreach ($definition['columns'] as $column) {
            $name = $column['Field'];
            $row[$name] = preg_match('/^(?:tinyint|int|bigint)/', $column['Type']) ? 1 : 'synthetic';
        }
        if ($t === 'control') { $row['mode'] = 'paused'; }
        if ($t === 'keys') { $row['revoked_at'] = 1; }
        if ($wpdb->insert($prefix . 'c2_' . $t, $row) === false) {
            throw new RuntimeException('Synthetic migration row setup failed.');
        }
    }
    $beforeSchema = migrationSchema();
    $beforeRows = migrationRows();
    $wpdb->errors = [];
    $wpdb->statements = [];
    $repeat = [];
    foreach ($schemas as $ddl) { $repeat = array_merge($repeat, dbDelta($ddl)); }
    checkMigration('second-install-zero-changes', $repeat === []);
    checkMigration('second-install-zero-DDL', !array_filter($wpdb->statements,
        static fn($sql) => (bool)preg_match('/^(?:ALTER|CREATE|DROP|TRUNCATE) /i', $sql)));
    checkMigration('second-install-no-database-errors', $wpdb->errors === []);
    checkMigration('second-install-exact-schema-preserved', migrationSchema() === $beforeSchema);
    checkMigration('second-install-all-synthetic-rows-preserved', migrationRows() === $beforeRows);
    $dry = [];
    foreach ($schemas as $ddl) { $dry = array_merge($dry, dbDelta($ddl, false)); }
    checkMigration('subsequent-dry-run-zero-changes', $dry === []);
    // The operator's paused-control INSERT IGNORE also preserves existing state.
    $wpdb->query("INSERT IGNORE INTO {$prefix}c2_control(id,mode,revision,updated) VALUES(1,'paused',1,1)");
    checkMigration('paused-control-and-existing-rows-preserved', migrationRows() === $beforeRows);
    echo json_encode(['pass' => count(array_filter($checks)), 'total' => count($checks),
        'checks' => $checks, 'dbDelta_plan' => $dry], JSON_PRETTY_PRINT), "\n";
} finally {
    foreach ($tables as $t) { $wpdb->query('DROP TABLE IF EXISTS ' . $prefix . 'c2_' . $t); }
}
