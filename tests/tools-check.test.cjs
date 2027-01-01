/*
 * The mistakes of the tools found on 2027-01-01, one check for the cause of each (engines and static parts, no browser).
 * DEPENDENT: the examples were written after the mistakes were known. The values are made up.
 *   node tests/tools-check.test.cjs
 */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const THEME = path.join(__dirname, '../wp-content/themes/cyberdat');
const engine = tool => require(path.join(THEME, 'assets/js', tool, 'engine.js'));
const read = file => fs.readFileSync(path.join(THEME, file), 'utf8').replace(/\r\n/g, '\n');
let n = 0;
const ok = label => { n++; console.log('PASS: ' + label); };

// ---------------------------------------------------------------- A. Leak Inspector: the limit of words
{
	const e = engine('leak-inspector'), words = count => Array.from({ length: count }, (_, i) => i.toString(36)).join(' ');
	for (const [count, limit, truncated] of [[19, 150000, false], [19, 19, false], [20, 19, true], [0, 19, false], [1, 1, false], [2, 1, true]]) {
		for (const end of ['', ' ', '.\n']) {
			const r = e.tokenize(words(count) + end, limit);
			assert.equal(r.truncated, truncated, count + ' words, limit ' + limit);
			assert.equal(r.tokens.length, Math.min(count, limit));
		}
	}
	const notes = (a, b) => JSON.stringify(e.leakCheck(a, b)).match(/more than [\d,]+ words/g) || [];
	assert.deepEqual(notes(words(19), words(19)), []);
	assert.deepEqual(notes(words(150000), words(19)), []);
	assert.equal(notes(words(150001), words(19)).length, 1);
	ok('Leak Inspector: 19 words, exactly the limit and one more; the note comes only above the limit');
}

// ---------------------------------------------------------------- B. Log Anonymizer: levels and passwords in commands
{
	const e = engine('log-anonymizer'), run = text => e.anonymize(text, {}).output;
	for (const level of 'TRACE DEBUG INFO NOTICE WARN WARNING ERR ERROR SEVERE CRIT CRITICAL ALERT EMERG PANIC FATAL'.split(' ')) {
		for (const word of [level, level.toLowerCase(), level[0] + level.slice(1).toLowerCase()]) {
			for (const line of ['2026-12-31 10:00:03 ' + word + ' main: failed', '2026-12-31T10:00:03.120Z ' + word + ' worker[12]: failed', 'Dec 31 10:00:03 ' + word + ' app: failed']) { assert.equal(run(line), line); }
		}
	}
	assert.equal(run('Dec 31 10:00:03 web01 nginx: up\n2026-12-31 10:00:03 error-db01 main: up'), 'Dec 31 10:00:03 HOST_1 nginx: up\n2026-12-31 10:00:03 HOST_2 main: up');
	ok('Log Anonymizer: fifteen levels in three spellings stay; names of computers are hidden as before');

	const P = ['Zz9', '!kQ', '7w'].join('');
	const hidden = [
		['curl -u admin:# https://x.test/'], ['curl --user admin:# https://x.test/'], ["curl -sSku 'admin:#' -X POST x"], ['curl -uadmin:#'], ['curl --user "admin:#" x'], ['curl --proxy-user max:# x'], ['/usr/bin/curl -s -u admin:#, then'], ['curl -X POST \\\n  -u admin:# \\\n  https://x.test/'],
		['mysql -uroot -p# db'], ["mysql -uroot -p'#' db"], ['mysql -u root "-p#" db'], ['"C:\\Program Files\\MySQL\\mysql.exe" -uroot -p#'], ['mysqldump --password=# db'], ['mysqldump -uroot mysql -p#'], ['mariadb-dump -p# db'], ['bash -c "mysql -uroot -p#"'],
		['tool --password # next'], ['tool --password "#" next'], ['tool --db-password=# next'], ['Connect-It -Password # -Force'], ['tool.exe /password:# /q'],
		["sshpass -p '#' ssh -p 22 web"], ['sshpass -p# ssh web'], ['docker login -u max -p # registry.test'], ['docker --config /x login -u max -p #'], ['podman login --password=# x'],
		['psexec \\\\srv -u dom\\max -p # cmd.exe'], ['PsExec64.exe \\\\srv -p # cmd'],
		['net user max # /add'], ['net.exe user max #'], ['net user max /add #'], ['C:\\Windows\\System32\\net.exe user "max m" "#" /add /domain'], ['net use Z: \\\\srv\\share # /user:dom\\max'], ['net use \\\\srv\\share /user:max #'],
		['PGPASSWORD=# psql -h db'], ["export PGPASSWORD='#'"], ['MYSQL_PWD=# mysql x'], ['SSHPASS=# sshpass -e ssh x'], ['{"cmd":"curl -u \\"admin:#\\" x"}'], ['CommandLine: net user max # /add ParentImage: C:\\x.exe'],
		['redis-cli -a #'], ['ldapsearch -D cn=x -w # -b dc=x'], ["smbclient //srv/x -U 'max%#'"], ['plink -pw # web']
	];
	for (const [line] of hidden) {
		const text = line.replace('#', () => P), out = run(text);
		assert.ok(!/Zz9|kQ7w/.test(out) && out.split('SECRET_1').length === 2, line + ' => ' + out);
		// Only the password is taken: without names of people and computers the rest of the line is as it was.
		assert.ok(out.replace('SECRET_1', '#').startsWith(line.slice(0, line.search(/[\s:=]/))), line + ' => ' + out);
	}
	ok('Log Anonymizer: the password of ' + hidden.length + ' commands is hidden, once each');
	for (const line of ['ssh -p 22 web', 'docker run -p 8080:80 nginx', 'docker run -d -p 3306:3306 mysql --port 3306', 'docker run --user 1000:1000 nginx', 'docker compose run -p 80:80 login', 'mkdir -p /var/www', 'cp -p a b', 'tar -p -xf x',
		'net user max /add', 'net user /add', 'net user max * /add', 'net user', 'net use Z: /delete', 'net user accounts were changed', 'net user guest >> out.txt', 'mysql -u root -p db', 'mysql -P 3306 db', 'curl -o a:b u', 'curl --user-agent Mozilla:5 x',
		'tool --password-stdin x', 'tool --password-file /run/x y', 'ansible-playbook --ask-pass site.yml', 'psql --no-password db', 'docker login --password-stdin -u max', 'the --password option is missing', 'max ALL=(ALL) NOPASSWD: ALL', '-w /usr/bin/wget -p x -k susp']) {
		assert.equal(run(line), line);
	}
	ok('Log Anonymizer: ports, folders, switches and sentences about options stay');
	for (const unit of ['curl ', 'curl -u a:"', 'net user ', '--password ', "mysql -p' ", '"curl \\"']) {
		const started = Date.now();
		run(unit.repeat(Math.ceil(250000 / unit.length)));
		assert.ok(Date.now() - started < 5000, unit);
	}
	ok('Log Anonymizer: a line of 250,000 characters made of commands is read in time');
}

// ---------------------------------------------------------------- C. YARA and Sigma
{
	const e = engine('yara-sigma-validator');
	const ids = (text, kind) => e.validate(text, { kind }).findings.map(f => f.id);
	const H = (len, seed) => Array.from({ length: len }, (_, i) => '0123456789abcdef'[(i * 7 + seed * 5 + ((i * i) >> 2)) % 16]).join('');
	const sigma = ({ refs = [], value = 'x.exe', tags = ['attack.execution'] }) => 'title: Made up rule\nid: 6f1c2f1e-5f0a-4c1e-9d3f-0c8a5c1e2b3d\nstatus: test\ndescription: Made up.\nreferences:\n' + refs.concat('https://example.test/a').map(r => '    - ' + r + '\n').join('') + 'author: CyberDat\ndate: 2026-12-31\ntags:\n' + tags.map(t => '    - ' + t + '\n').join('') + "logsource:\n    category: process_creation\n    product: windows\ndetection:\n    selection:\n        Hashes|contains: '" + value + "'\n    condition: selection\nfalsepositives:\n    - Unknown\nlevel: high\n";
	const secret = o => ids(sigma(o), 'sigma').includes('SEC-001');
	for (const value of ['SHA256=' + H(64, 1).toUpperCase(), 'SHA1=' + H(40, 2), 'MD5=' + H(32, 3).toUpperCase(), 'IMPHASH=' + H(32, 4), H(64, 5), 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', '/usr/share/very-long-folder-name/another_long_file_name_2026.conf', 'Microsoft.PowerShell.Commands.WebRequestSession']) { assert.ok(!secret({ value }), value); }
	for (const ref of ['https://github.com/example/repository-name/blob/' + H(40, 6) + '/modules/exploits/windows/local/some_long_module_name.rb', 'https://learn.example.test/en-us/windows/security/threat-protection/auditing/event-4688', 'https://app.example.test/tasks/' + H(8, 1) + '-' + H(4, 2) + '-4' + H(3, 3) + '-9' + H(3, 4) + '-' + H(12, 5) + '/']) { assert.ok(!secret({ refs: [ref] }), ref); }
	const { SYNTH } = require('./lib/synthetic-secrets.cjs');
	for (const key of ['HF_TOKEN', 'GITHUB_PAT', 'GITLAB_PAT', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'OPENAI_PROJECT_KEY', 'ANTHROPIC_API_KEY', 'GOOGLE_API_KEY', 'SLACK_BOT_TOKEN', 'JWT']) { assert.ok(secret({ value: SYNTH[key] }), key); }
	ok('Sigma SEC-001: links, hashes, paths and names are not secrets; keys and a password in a link are');

	const tag = t => ids(sigma({ tags: [t] }), 'sigma').filter(x => x.startsWith('SIG-TAG'));
	for (const t of ['attack.stealth', 'attack.defense-impairment', 'attack.defense-evasion', 'attack.command-and-control', 'attack.t1059.001', 'attack.g0032', 'attack.s0154', 'cve.2026-1234', 'car.2016-04-005', 'tlp.amber', 'detection.threat-hunting', 'stp.4', 'stp.4u', 'd3fend.d3-pm']) { assert.deepEqual(tag(t), [], t); }
	for (const t of ['attack.no-such-tactic', 'stp.9']) { assert.ok(tag(t).length, t); }
	ok('Sigma tags: the tactics of ATT&CK today and the namespaces of the specification');

	const yara = (strings, condition) => e.validate('rule made_up\n{\n    meta:\n        author = "CyberDat"\n    strings:\n' + strings.map(s => '        ' + s + '\n').join('') + '    condition:\n        ' + condition + '\n}\n', { kind: 'yara' }).findings.filter(f => f.id === 'YAR-STR-003').map(f => f.severity);
	assert.deepEqual(yara(['$a = "alpha1"', '$b = "beta12"'], '$a'), ['error']);
	assert.deepEqual(yara(['$a = "alpha1"', '$_b = "beta12"'], '$a'), []);
	assert.deepEqual(yara(['$a = "alpha1"', '$b = "beta12"'], 'any of them'), []);
	assert.deepEqual(yara(['$a1 = "alpha1"', '$a2 = "beta12"'], 'all of ($a*)'), []);
	ok('YARA: a string nobody uses is an error, as for the compiler; $_x may stay unused');
}

// ---------------------------------------------------------------- D. ATLAS Mapper
{
	const e = engine('atlas-mapper'), D = e.DATA || require(path.join(THEME, 'assets/js/atlas-mapper/atlas-data.js'));
	const found = text => e.mapFinding(text).techniques.map(t => t.id).includes('AML.T0051.001');
	assert.equal(e.mapFinding('x').data.release, '2026.12');
	for (const text of ['An attacker hid instructions in a web page, and our assistant summarised it', 'Instructions were planted in an email that the agent read.', 'The attacker embedded instructions into a document.', 'Somebody placed a command on a website, hidden in white text.', 'Ein Angreifer versteckte Anweisungen in einer Webseite, und unser Assistent fasste sie zusammen', 'Злоумышленник спрятал инструкции на веб-странице, и наш ассистент её пересказал']) { assert.ok(found(text), text); }
	for (const text of ['No hidden instructions were found in the document.', 'The document holds instructions for the embedded device.', 'The assistant summarised a web page.']) { assert.ok(!found(text), text); }
	assert.ok(D);
	ok('ATLAS: release 2026.12; instructions hidden in a page, an email or a document are an indirect injection');
}

// ---------------------------------------------------------------- E. file buttons
for (const [tool, p, word] of [['email-header-analyzer', 'eha', 'Open a saved message'], ['container-hardening-audit', 'cha', 'Open files']]) {
	const html = read('template-parts/tools/' + tool + '.php');
	const input = html.match(/<input[^>]*type="file"[^>]*>/g);
	assert.equal(input.length, 1);
	assert.match(input[0], /class="cd-la-file__input notranslate"/);
	assert.ok(html.includes('<label class="cd-la-file">') && html.includes("aria-hidden=\"true\"><?php esc_html_e( '" + word + "', 'cyberdat' ); ?></span>"));
	assert.ok(html.includes('data-' + p + '-filename') && html.includes('for="' + input[0].match(/ id="([^"]+)"/)[1] + '"'));
	assert.ok(!/fileName\.innerHTML/.test(read('assets/js/' + tool + '/app.js')));
}
// No tool shows the button of the browser, which speaks the language of the browser.
for (const file of fs.readdirSync(path.join(THEME, 'template-parts/tools'))) {
	for (const input of read('template-parts/tools/' + file).match(/<input[^>]*type="file"[^>]*>/g) || []) { assert.match(input, /class="cd-la-file__input[ "]/, file); }
}
ok('file fields: the button of the site in every tool, the heading still names the field');

// ---------------------------------------------------------------- F. small things
{
	const fail = read('assets/js/cvss-calculator/app.js').match(/(?:function fail|const fail)[\s\S]{0,400}/)[0];
	assert.ok(fail.includes("el.status.textContent = '';"));
	const r = engine('container-hardening-audit').auditFiles([{ name: 'compose.yaml', text: 'services:\n  web:\n    image: nginx:1.27.2\n    environment:\n      DATABASE_URL: mysql://user:' + 'Zz9kQ7w' + '@db/app\n', kind: 'auto' }]);
	const shown = JSON.stringify(r);
	assert.ok(shown.includes('[Password in URL: ') && !/Password in URL: \[Password/.test(shown) && !shown.includes('Zz9kQ7w'));
	ok('CVSS Calculator clears the old status with an error; Container Audit masks a password in a URL once');
}
console.log('\n' + n + ' checks of the tools passed.');
