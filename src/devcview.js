'use strict';
// Offline parser, static security analyzer, audit/diff Markdown builders and CSV exporter
// for devcontainer.json, .devcontainer.json and *.devcontainer.json (JSONC supported).
// Zero Docker/Codespaces execution, zero network calls.

const SECRET_KEY_RE = /(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?TOKEN|CLIENT_?SECRET)/i;
const SAFE_ENV_REF_RE = /^\$\{(localEnv|containerEnv):[^}]+\}$/;
const CURL_PIPE_SH_RE = /(?:curl|wget)\b[^|\n;]*\|\s*(?:sudo\s+)?(?:ba|da|z|a)?sh\b/i;
const DOCKER_SOCK_RE = /\/var\/run\/docker\.sock\b/i;

function stripJsonc(text) {
  let out = '';
  let i = 0;
  let inStr = false;
  let esc = false;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];
    if (inStr) {
      out += ch;
      if (esc) { esc = false; }
      else if (ch === '\\') { esc = true; }
      else if (ch === '"') { inStr = false; }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < text.length && text[i] !== '\n') { out += ' '; i += 1; }
      continue;
    }
    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        out += text[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      if (i < text.length) { out += '  '; i += 2; }
      continue;
    }
    out += ch;
    i += 1;
  }
  // Strip trailing commas before } or ] outside strings
  let clean = '';
  inStr = false;
  esc = false;
  for (let j = 0; j < out.length; j += 1) {
    const ch = out[j];
    if (inStr) {
      clean += ch;
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      clean += ch;
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k])) k += 1;
      if (out[k] === '}' || out[k] === ']') {
        clean += ' ';
        continue;
      }
    }
    clean += ch;
  }
  return clean;
}

function findLine(text, needle) {
  if (!needle) return 1;
  const idx = text.indexOf(needle);
  if (idx < 0) return 1;
  let line = 1;
  for (let i = 0; i < idx; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function stringifyHook(val) {
  if (typeof val === 'string') return val;
  if (Array.isArray(val)) return val.join(' ');
  if (val && typeof val === 'object') {
    return Object.entries(val).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(' ') : String(v)}`).join(' ; ');
  }
  return String(val == null ? '' : val);
}

function isUnpinnedImage(img) {
  const s = String(img || '').trim();
  if (!s) return false;
  if (s.includes('@sha256:')) return false;
  if (/:latest$/i.test(s)) return true;
  const lastSlash = s.lastIndexOf('/');
  const lastColon = s.lastIndexOf(':');
  return lastColon <= lastSlash;
}

function isUnpinnedFeature(featId) {
  const s = String(featId || '').trim();
  if (!s || s.startsWith('./') || s.startsWith('../')) return false;
  if (s.includes('@sha256:')) return false;
  if (/:latest$/i.test(s)) return true;
  const lastSlash = s.lastIndexOf('/');
  const lastColon = s.lastIndexOf(':');
  return lastColon <= lastSlash;
}

function parseMount(m) {
  if (typeof m === 'string') {
    const parts = {};
    for (const seg of m.split(',')) {
      const eq = seg.indexOf('=');
      if (eq > 0) parts[seg.slice(0, eq).trim()] = seg.slice(eq + 1).trim();
      else if (seg.trim() === 'readonly' || seg.trim() === 'ro') parts.readonly = 'true';
    }
    return {
      source: parts.source || parts.src || '(unnamed)',
      target: parts.target || parts.dst || parts.destination || '(unnamed)',
      type: parts.type || 'bind',
      readOnly: parts.readonly === 'true' || parts.ro === 'true',
      raw: m,
    };
  }
  if (m && typeof m === 'object') {
    return {
      source: String(m.source || '(unnamed)'),
      target: String(m.target || '(unnamed)'),
      type: String(m.type || 'bind'),
      readOnly: !!m.readOnly,
      raw: JSON.stringify(m),
    };
  }
  return { source: '(unknown)', target: '(unknown)', type: 'bind', readOnly: false, raw: String(m) };
}

function parseDevcontainer(input, fileName = 'devcontainer.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const totalLines = text ? text.split(/\r?\n/).length : 0;
  const clean = stripJsonc(text);
  let data;
  try {
    data = JSON.parse(clean);
  } catch (e) {
    throw new Error(`Invalid JSONC in ${fileName}: ${e.message}`);
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error(`${fileName} must contain a JSON object at the top level.`);
  }

  const buildObj = data.build && typeof data.build === 'object' ? data.build : null;
  const dockerfile = (buildObj && buildObj.dockerfile) || data.dockerFile || '';
  const composeFile = Array.isArray(data.dockerComposeFile)
    ? data.dockerComposeFile.join(', ')
    : (data.dockerComposeFile || '');
  const image = typeof data.image === 'string' ? data.image : '';
  const sourceType = image ? 'image' : (dockerfile ? 'dockerfile' : (composeFile ? 'dockerCompose' : 'unspecified'));
  const baseRef = image || dockerfile || (composeFile ? `${composeFile} (${data.service || 'service'})` : '(unspecified)');

  const container = {
    name: String(data.name || pathBase(fileName)),
    sourceType,
    image,
    dockerfile: String(dockerfile || ''),
    composeFile: String(composeFile || ''),
    service: String(data.service || ''),
    baseRef,
    remoteUser: String(data.remoteUser || '(default)'),
    containerUser: String(data.containerUser || '(default)'),
    workspaceFolder: String(data.workspaceFolder || '(default)'),
    privileged: !!data.privileged,
    runArgs: Array.isArray(data.runArgs) ? data.runArgs.map(String) : [],
  };

  const features = [];
  if (data.features && typeof data.features === 'object' && !Array.isArray(data.features)) {
    for (const [id, opts] of Object.entries(data.features)) {
      const colon = id.lastIndexOf(':');
      const slash = id.lastIndexOf('/');
      const version = colon > slash ? id.slice(colon + 1) : '(unpinned)';
      features.push({
        id,
        version,
        options: opts && typeof opts === 'object' ? JSON.stringify(opts) : String(opts || '{}'),
        line: findLine(text, `"${id}"`),
      });
    }
  }

  const extensions = [];
  const vsCustom = data.customizations && data.customizations.vscode && typeof data.customizations.vscode === 'object'
    ? data.customizations.vscode : {};
  const extList = []
    .concat(Array.isArray(vsCustom.extensions) ? vsCustom.extensions : [])
    .concat(Array.isArray(data.extensions) ? data.extensions : []);
  const seenExt = new Set();
  for (const extId of extList) {
    const id = String(extId || '').trim();
    if (!id || seenExt.has(id.toLowerCase())) continue;
    seenExt.add(id.toLowerCase());
    extensions.push({
      id,
      source: Array.isArray(vsCustom.extensions) && vsCustom.extensions.includes(extId) ? 'customizations.vscode' : 'legacy.extensions',
      line: findLine(text, `"${id}"`),
    });
  }

  const ports = [];
  const portAttrs = data.portsAttributes && typeof data.portsAttributes === 'object' ? data.portsAttributes : {};
  if (Array.isArray(data.forwardPorts)) {
    for (const p of data.forwardPorts) {
      const portStr = String(p);
      const pa = portAttrs[portStr] || {};
      ports.push({
        port: portStr,
        label: String(pa.label || ''),
        onAutoForward: String(pa.onAutoForward || 'notify'),
        visibility: String(pa.visibility || 'private'),
        line: findLine(text, portStr),
      });
    }
  }

  const mounts = [];
  if (Array.isArray(data.mounts)) {
    for (const m of data.mounts) {
      const parsedMount = parseMount(m);
      mounts.push({
        ...parsedMount,
        line: findLine(text, parsedMount.target !== '(unnamed)' ? parsedMount.target : parsedMount.source),
      });
    }
  }

  const hookNames = ['initializeCommand', 'onCreateCommand', 'updateContentCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand'];
  const hooks = [];
  for (const hk of hookNames) {
    if (data[hk] !== undefined && data[hk] !== null && data[hk] !== '') {
      const cmd = stringifyHook(data[hk]);
      hooks.push({
        stage: hk,
        command: cmd,
        line: findLine(text, `"${hk}"`),
      });
    }
  }

  const envs = [];
  for (const scope of ['containerEnv', 'remoteEnv']) {
    const obj = data[scope];
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      for (const [k, v] of Object.entries(obj)) {
        const val = String(v == null ? '' : v);
        envs.push({
          scope,
          key: k,
          value: val,
          isRef: SAFE_ENV_REF_RE.test(val),
          line: findLine(text, `"${k}"`),
        });
      }
    }
  }

  const findings = [];
  const addFinding = (severity, category, rule, line, target, message) => {
    findings.push({ severity, category, rule, line, target, message });
  };

  // 1. Privileged container
  if (container.privileged) {
    addFinding('error', 'runtime', 'privileged-container', findLine(text, '"privileged"'), 'privileged', 'Container requests privileged: true, granting full host kernel capabilities.');
  }
  for (const arg of container.runArgs) {
    if (/^--privileged(=true)?$/i.test(arg.trim())) {
      addFinding('error', 'runtime', 'privileged-container', findLine(text, arg), 'runArgs', 'runArgs contains --privileged, granting full host kernel capabilities.');
    }
    if (DOCKER_SOCK_RE.test(arg)) {
      addFinding('error', 'mount', 'docker-socket-mount', findLine(text, 'docker.sock'), 'runArgs', 'runArgs mounts /var/run/docker.sock, giving the container root-equivalent host access.');
    }
  }

  // 2. Root user
  if (container.remoteUser.toLowerCase() === 'root') {
    addFinding('warning', 'user', 'root-remote-user', findLine(text, '"remoteUser"'), 'remoteUser', 'remoteUser is set to root; prefer a non-root user such as vscode or node.');
  }
  if (container.containerUser.toLowerCase() === 'root') {
    addFinding('warning', 'user', 'root-remote-user', findLine(text, '"containerUser"'), 'containerUser', 'containerUser is set to root; prefer a non-root user.');
  }

  // 3. Unpinned :latest base image
  if (container.image && isUnpinnedImage(container.image)) {
    addFinding('warning', 'reproducibility', 'unpinned-latest-image', findLine(text, '"image"'), container.image, 'Base image uses :latest or has no pinned version tag/digest.');
  }

  // 4. Unpinned features
  for (const f of features) {
    if (isUnpinnedFeature(f.id)) {
      addFinding('warning', 'reproducibility', 'unpinned-feature', f.line, f.id, `Dev Container Feature "${f.id}" uses :latest or has no pinned version.`);
    }
  }

  // 5. Docker socket mounts
  for (const m of mounts) {
    if (DOCKER_SOCK_RE.test(m.raw)) {
      addFinding('error', 'mount', 'docker-socket-mount', m.line, m.source, 'Host Docker socket (/var/run/docker.sock) is mounted into the container.');
    }
  }

  // 6. curl | sh in lifecycle hooks
  for (const h of hooks) {
    if (CURL_PIPE_SH_RE.test(h.command)) {
      addFinding('error', 'hook', 'curl-pipe-shell-hook', h.line, h.stage, `${h.stage} pipes a remote script directly into a shell (curl/wget | sh).`);
    }
  }

  // 7. Plaintext env secrets
  for (const e of envs) {
    if (SECRET_KEY_RE.test(e.key) && e.value && !e.isRef && !/^\$\{/.test(e.value)) {
      addFinding('error', 'secret', 'plaintext-env-secret', e.line, `${e.scope}.${e.key}`, `Environment variable "${e.key}" appears to contain a hardcoded secret instead of \${localEnv:...}.`);
    }
  }

  // Build unified rows for the viewer table
  const rows = [];
  const findingsFor = (target) => findings.filter((f) => f.target === target);
  const pushRow = (kind, section, name, signature, badge, line, raw, attrs, matchedFindings) => {
    const flist = matchedFindings || [];
    const errorCount = flist.filter((f) => f.severity === 'error').length;
    const warningCount = flist.filter((f) => f.severity === 'warning').length;
    const risk = errorCount ? `${errorCount} error${errorCount > 1 ? 's' : ''}` : (warningCount ? `${warningCount} warning${warningCount > 1 ? 's' : ''}` : 'ok');
    rows.push({
      index: rows.length + 1,
      line,
      kind,
      section,
      name,
      signature,
      badge,
      risk,
      errorCount,
      warningCount,
      raw,
      attrs,
      findings: flist,
    });
  };

  // Base image / runtime row
  const runtimeFindings = findings.filter((f) => f.target === container.image || f.target === 'privileged' || f.target === 'runArgs' || f.target === 'remoteUser' || f.target === 'containerUser');
  pushRow(
    'runtime',
    'Container',
    container.name,
    container.baseRef,
    container.sourceType,
    findLine(text, container.image ? '"image"' : '"name"'),
    JSON.stringify({ name: container.name, baseRef: container.baseRef, remoteUser: container.remoteUser, runArgs: container.runArgs }, null, 2),
    [
      { key: 'Name', value: container.name },
      { key: 'Source', value: container.sourceType },
      { key: 'Base Image / File', value: container.baseRef },
      { key: 'remoteUser', value: container.remoteUser },
      { key: 'workspaceFolder', value: container.workspaceFolder },
      { key: 'runArgs', value: container.runArgs.length ? container.runArgs.join(' ') : '(none)' },
    ],
    runtimeFindings,
  );

  for (const f of features) {
    pushRow(
      'feature',
      'Features',
      f.id,
      f.version,
      'feature',
      f.line,
      `"${f.id}": ${f.options}`,
      [
        { key: 'Feature ID', value: f.id },
        { key: 'Version', value: f.version },
        { key: 'Options', value: f.options },
      ],
      findingsFor(f.id),
    );
  }

  for (const ext of extensions) {
    pushRow(
      'extension',
      'VS Code Extensions',
      ext.id,
      ext.source,
      'extension',
      ext.line,
      `"${ext.id}"`,
      [
        { key: 'Extension ID', value: ext.id },
        { key: 'Declared In', value: ext.source },
      ],
      [],
    );
  }

  for (const p of ports) {
    pushRow(
      'port',
      'Forwarded Ports',
      `port ${p.port}`,
      p.label || p.onAutoForward,
      p.visibility,
      p.line,
      `forwardPorts: ${p.port} (${p.label || 'unlabeled'})`,
      [
        { key: 'Port', value: p.port },
        { key: 'Label', value: p.label || '(none)' },
        { key: 'onAutoForward', value: p.onAutoForward },
        { key: 'Visibility', value: p.visibility },
      ],
      [],
    );
  }

  for (const m of mounts) {
    pushRow(
      'mount',
      'Mounts',
      m.target,
      m.source,
      m.readOnly ? `${m.type} (ro)` : m.type,
      m.line,
      m.raw,
      [
        { key: 'Type', value: m.type },
        { key: 'Source', value: m.source },
        { key: 'Target', value: m.target },
        { key: 'Read-Only', value: m.readOnly ? 'yes' : 'no' },
      ],
      findingsFor(m.source),
    );
  }

  for (const h of hooks) {
    pushRow(
      'hook',
      'Lifecycle Hooks',
      h.stage,
      h.command.slice(0, 80),
      'hook',
      h.line,
      `"${h.stage}": ${JSON.stringify(h.command)}`,
      [
        { key: 'Stage', value: h.stage },
        { key: 'Command', value: h.command },
      ],
      findingsFor(h.stage),
    );
  }

  for (const e of envs) {
    const displayVal = SECRET_KEY_RE.test(e.key) && !e.isRef ? '[REDACTED LITERAL]' : e.value;
    pushRow(
      'env',
      e.scope,
      e.key,
      displayVal,
      e.isRef ? 'localEnv' : 'literal',
      e.line,
      `"${e.key}": "${displayVal}"`,
      [
        { key: 'Scope', value: e.scope },
        { key: 'Variable', value: e.key },
        { key: 'Value', value: displayVal },
        { key: 'Env Reference', value: e.isRef ? 'yes' : 'no' },
      ],
      findingsFor(`${e.scope}.${e.key}`),
    );
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    fileName,
    totalLines,
    container,
    features,
    extensions,
    ports,
    mounts,
    hooks,
    envs,
    findings,
    rows,
    stats: {
      rowCount: rows.length,
      featureCount: features.length,
      extensionCount: extensions.length,
      portCount: ports.length,
      mountCount: mounts.length,
      hookCount: hooks.length,
      envCount: envs.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function pathBase(p) {
  const parts = String(p || 'devcontainer.json').split(/[\\/]/);
  return parts[parts.length - 1] || 'devcontainer.json';
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildAuditMarkdown(entries) {
  const lines = ['# Devcontainer & Codespaces Security and Reproducibility Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- Files audited: ${entries.length}`);
  lines.push(`- Total errors: ${totalErrors}`);
  lines.push(`- Total warnings: ${totalWarnings}`);
  lines.push('');

  for (const { fileName, parsed } of entries) {
    const c = parsed.container;
    lines.push(`## ${fileName}`);
    lines.push('');
    lines.push(`- Container: \`${c.name}\``);
    lines.push(`- Base (${c.sourceType}): \`${c.baseRef}\``);
    lines.push(`- remoteUser: \`${c.remoteUser}\``);
    lines.push(`- Counts: ${parsed.stats.featureCount} features, ${parsed.stats.extensionCount} extensions, ${parsed.stats.portCount} ports, ${parsed.stats.mountCount} mounts, ${parsed.stats.hookCount} hooks`);
    lines.push('');
    if (!parsed.findings.length) {
      lines.push('No static security or reproducibility findings.');
      lines.push('');
    } else {
      lines.push('| Severity | Rule | Line | Target | Finding |');
      lines.push('| --- | --- | ---: | --- | --- |');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
      }
      lines.push('');
    }
  }
  return `${lines.join('\n')}\n`;
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    '# Devcontainer Comparison',
    '',
    `- Baseline: \`${leftName}\` (\`${left.container.baseRef}\`, remoteUser: \`${left.container.remoteUser}\`)`,
    `- Target: \`${rightName}\` (\`${right.container.baseRef}\`, remoteUser: \`${right.container.remoteUser}\`)`,
    '',
    '## Container Header Changes',
    '',
    '| Field | Baseline | Target |',
    '| --- | --- | --- |',
    `| Base | \`${left.container.baseRef}\` | \`${right.container.baseRef}\` |`,
    `| remoteUser | \`${left.container.remoteUser}\` | \`${right.container.remoteUser}\` |`,
    `| privileged | ${left.container.privileged} | ${right.container.privileged} |`,
    `| Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} |`,
    `| Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} |`,
    '',
  ];

  const diffSet = (title, lArr, rArr) => {
    const ls = new Set(lArr);
    const rs = new Set(rArr);
    const added = [...rs].filter((x) => !ls.has(x));
    const removed = [...ls].filter((x) => !rs.has(x));
    lines.push(`## ${title}`);
    lines.push('');
    if (!added.length && !removed.length) {
      lines.push('No changes.');
    } else {
      for (const a of added) lines.push(`- Added: \`${a}\``);
      for (const r of removed) lines.push(`- Removed: \`${r}\``);
    }
    lines.push('');
  };

  diffSet('Feature Changes', left.features.map((x) => x.id), right.features.map((x) => x.id));
  diffSet('Extension Changes', left.extensions.map((x) => x.id), right.extensions.map((x) => x.id));
  diffSet('Forwarded Port Changes', left.ports.map((x) => x.port), right.ports.map((x) => x.port));
  diffSet('Mount Changes', left.mounts.map((x) => `${x.source} -> ${x.target}`), right.mounts.map((x) => `${x.source} -> ${x.target}`));
  diffSet('Lifecycle Hook Changes', left.hooks.map((x) => `${x.stage}: ${x.command}`), right.hooks.map((x) => `${x.stage}: ${x.command}`));

  return `${lines.join('\n')}\n`;
}

function buildEnvSpecMarkdown(parsed, fileName) {
  const c = parsed.container;
  const lines = [
    `# Devcontainer Inventory: ${fileName}`,
    '',
    `- Name: \`${c.name}\``,
    `- Base (${c.sourceType}): \`${c.baseRef}\``,
    `- remoteUser: \`${c.remoteUser}\``,
    '',
    '## Dev Container Features',
    '',
  ];
  if (parsed.features.length) {
    lines.push('| Feature | Version | Options | Line |');
    lines.push('| --- | --- | --- | ---: |');
    for (const f of parsed.features) lines.push(`| \`${f.id}\` | \`${f.version}\` | \`${f.options}\` | ${f.line} |`);
  } else {
    lines.push('None.');
  }
  lines.push('', '## VS Code Extensions', '');
  if (parsed.extensions.length) {
    for (const e of parsed.extensions) lines.push(`- \`${e.id}\` (${e.source}, line ${e.line})`);
  } else {
    lines.push('None.');
  }
  lines.push('', '## Forwarded Ports', '');
  if (parsed.ports.length) {
    lines.push('| Port | Label | onAutoForward | Visibility |');
    lines.push('| --- | --- | --- | --- |');
    for (const p of parsed.ports) lines.push(`| ${p.port} | ${p.label || '-'} | ${p.onAutoForward} | ${p.visibility} |`);
  } else {
    lines.push('None.');
  }
  lines.push('', '## Mounts & Lifecycle Hooks', '');
  for (const m of parsed.mounts) lines.push(`- Mount (${m.type}): \`${m.source}\` -> \`${m.target}\``);
  for (const h of parsed.hooks) lines.push(`- Hook \`${h.stage}\`: \`${h.command}\``);
  if (!parsed.mounts.length && !parsed.hooks.length) lines.push('None.');
  lines.push('');
  return `${lines.join('\n')}\n`;
}

function buildEnvSpecCsv(parsed) {
  const out = ['Category,Section,Name,Value,Status,Line'];
  for (const r of parsed.rows) {
    out.push([r.kind, r.section, r.name, r.signature, r.risk, r.line].map(csvCell).join(','));
  }
  return `${out.join('\n')}\n`;
}

module.exports = {
  stripJsonc,
  parseDevcontainer,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildEnvSpecMarkdown,
  buildEnvSpecCsv,
};
