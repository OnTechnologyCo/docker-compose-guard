# DockerSec & Compose Guard (`docker-compose-guard`)

**Zero-dependency CIS/OWASP `Dockerfile` & `docker-compose.yml` Security Auditor CLI + Kubernetes Kyverno ClusterPolicy.**  
Catch root containers, unpinned `:latest` tags, hardcoded `ENV` secrets, `curl | sh` layers, `privileged: true`, `/var/run/docker.sock` host escapes, `network_mode: host`, and publicly bound DB ports (`5432/3306/6379/27017`) before deploying.

- **Live Interactive Web Auditor:** https://ontechnologyco.github.io/docker-compose-guard/
- **Kubernetes Kyverno Policy:** [`policies/kyverno-nonroot-guard.yaml`](./policies/kyverno-nonroot-guard.yaml)
- **Download Release `v1.0.0`:** https://github.com/OnTechnologyCo/docker-compose-guard/releases/latest

## Usage (Zero Dependencies)
```bash
python cli/dockersec.py Dockerfile
python cli/dockersec.py docker-compose.yml
python -m unittest -v test_dockersec.py
```

## License
MIT License — Copyright (c) 2026 OnTechnologyCo.
