// DOM-safe client-side CIS/OWASP Dockerfile & docker-compose.yml Security Auditor

const SAMPLES = {
  dockerfile_risky: `FROM node:latest
ENV OPENAI_API_KEY=sk-proj-1234567890abcdef1234567890abcdef
ADD https://example.com/setup.tar.gz /app/
RUN curl -s https://example.com/install.sh | bash
CMD ["node", "server.js"]`,
  dockerfile_clean: `FROM node:22.12-alpine
WORKDIR /app
COPY package*.json ./
RUN adduser -D appuser
USER appuser
HEALTHCHECK CMD wget -qO- http://localhost:3000/health || exit 1
CMD ["node", "server.js"]`,
  compose_risky: `services:
  app:
    image: myorg/app:latest
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      DB_PASSWORD: supersecretpassword123
  db:
    image: postgres:16.4
    ports:
      - "5432:5432"`,
  compose_clean: `services:
  app:
    image: myorg/app:1.4.2
    read_only: true
    environment:
      DB_PASSWORD: \${DB_PASSWORD}
  db:
    image: postgres:16.4-alpine
    ports:
      - "127.0.0.1:5432:5432"`
};

const SECRET_RE = /(?:API_KEY|SECRET|PASSWORD|TOKEN|PRIVATE_KEY|AWS_SECRET)\s*[:=]\s*["']?(?!\$\{?[A-Z0-9_]+\}?)[A-Za-z0-9._:/+=-]{12,}["']?/im;
const KNOWN_KEY_RE = /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/;

let currentTab = 'dockerfile';
const codeInput = document.getElementById('codeInput');
const inputLabel = document.getElementById('inputLabel');
const scoreBanner = document.getElementById('scoreBanner');
const findingsList = document.getElementById('findingsList');
const rawOutput = document.getElementById('rawOutput');

function auditDockerfile(text) {
  const findings = [];
  let penalty = 0;
  const add = (rule, severity, weight, msg) => { penalty += weight; findings.push({ rule, severity, msg }); };

  const fromMatches = [...text.matchAll(/^\s*FROM\s+([^\s]+)/gim)];
  for (const m of fromMatches) {
    const img = m[1];
    if (img.toLowerCase() !== 'scratch' && (img.endsWith(':latest') || (!img.includes(':') && !img.includes('@')))) {
      add('DOCKER_UNPINNED_BASE_IMAGE', 'HIGH', 16, `Base image "${img}" is unpinned (:latest or missing tag).`);
      break;
    }
  }
  const users = [...text.matchAll(/^\s*USER\s+([^\s]+)/gim)].map((m) => m[1].toLowerCase());
  if (!users.length || ['root', '0', '0:0'].includes(users[users.length - 1])) {
    add('DOCKER_RUNS_AS_ROOT', 'HIGH', 18, 'Container runs as root (missing non-root USER instruction).');
  }
  if (SECRET_RE.test(text) || KNOWN_KEY_RE.test(text)) {
    add('DOCKER_HARDCODED_SECRET', 'CRITICAL', 30, 'Hardcoded secret or API key baked into Dockerfile ENV/ARG.');
  }
  if (/^\s*RUN\b[^\n]*(?:curl|wget)\b[^\n]*\|\s*(?:sh|bash)/im.test(text)) {
    add('DOCKER_PIPE_TO_SHELL', 'HIGH', 18, 'Unverified curl/wget piped directly into shell.');
  }
  if (!/^\s*HEALTHCHECK\b/im.test(text)) {
    add('DOCKER_MISSING_HEALTHCHECK', 'LOW', 6, 'Missing HEALTHCHECK instruction.');
  }
  if (/^\s*ADD\s+https?:\/\//im.test(text)) {
    add('DOCKER_REMOTE_ADD', 'MEDIUM', 12, 'ADD https:// downloads unverified remote archives.');
  }
  const score = Math.max(0, 100 - Math.min(100, penalty));
  return { score, grade: score >= 85 ? 'HARDENED' : score >= 55 ? 'WARN' : 'VULNERABLE', findings };
}

function auditCompose(text) {
  const findings = [];
  let penalty = 0;
  const add = (rule, severity, weight, msg) => { penalty += weight; findings.push({ rule, severity, msg }); };

  if (/^\s*privileged\s*:\s*true\b/im.test(text)) add('COMPOSE_PRIVILEGED_CONTAINER', 'CRITICAL', 35, 'privileged: true grants full host kernel access.');
  if (text.includes('/var/run/docker.sock')) add('COMPOSE_DOCKER_SOCK_MOUNT', 'CRITICAL', 30, 'Mounting /var/run/docker.sock allows root host takeover.');
  if (/^\s*network_mode\s*:\s*["']?host["']?\b/im.test(text)) add('COMPOSE_HOST_NETWORK', 'HIGH', 18, 'network_mode: host bypasses network isolation.');
  if (/^\s*image\s*:\s*[^\s#]+:latest\b/im.test(text)) add('COMPOSE_UNPINNED_LATEST', 'MEDIUM', 12, 'Service uses unpinned :latest image tag.');
  if (SECRET_RE.test(text) || KNOWN_KEY_RE.test(text)) add('COMPOSE_HARDCODED_SECRET', 'CRITICAL', 28, 'Hardcoded secret/password in Compose environment.');
  if (/(?:^|\s|["'-])(?:0\.0\.0\.0:)?(?:5432|3306|6379|27017)\s*:\s*(?:5432|3306|6379|27017)/im.test(text) && !text.includes('127.0.0.1:')) {
    add('COMPOSE_PUBLIC_DB_PORT', 'HIGH', 18, 'Database port bound publicly instead of 127.0.0.1.');
  }
  const score = Math.max(0, 100 - Math.min(100, penalty));
  return { score, grade: score >= 85 ? 'HARDENED' : score >= 55 ? 'WARN' : 'VULNERABLE', findings };
}

function run() {
  const text = codeInput.value || '';
  const res = currentTab === 'dockerfile' ? auditDockerfile(text) : auditCompose(text);
  scoreBanner.textContent = `Container Security: ${res.score}/100 (${res.grade}) · ${res.findings.length} finding(s)`;
  scoreBanner.className = 'score-banner ' + (res.grade === 'HARDENED' ? 'score-hardened' : res.grade === 'WARN' ? 'score-warn' : 'score-vuln');

  const rows = (res.findings.length ? res.findings : [{ severity: 'LOW', rule: 'ALL_PASS', msg: 'All CIS/OWASP container checks passed!' }]).map((f) => {
    const li = document.createElement('li');
    li.className = 'sev-' + f.severity;
    li.textContent = `[${f.severity}] ${f.rule}: ${f.msg}`;
    return li;
  });
  findingsList.replaceChildren(...rows);
  rawOutput.textContent = JSON.stringify(res, null, 2);
}

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    currentTab = btn.dataset.tab;
    inputLabel.textContent = currentTab === 'dockerfile' ? 'Paste Dockerfile' : 'Paste docker-compose.yml';
    codeInput.value = currentTab === 'dockerfile' ? SAMPLES.dockerfile_risky : SAMPLES.compose_risky;
    run();
  });
});

document.getElementById('scanBtn').addEventListener('click', run);
document.getElementById('riskyBtn').addEventListener('click', () => { codeInput.value = currentTab === 'dockerfile' ? SAMPLES.dockerfile_risky : SAMPLES.compose_risky; run(); });
document.getElementById('cleanBtn').addEventListener('click', () => { codeInput.value = currentTab === 'dockerfile' ? SAMPLES.dockerfile_clean : SAMPLES.compose_clean; run(); });

codeInput.value = SAMPLES.dockerfile_risky;
run();
