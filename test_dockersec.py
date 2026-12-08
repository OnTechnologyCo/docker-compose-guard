import pathlib
import unittest

from cli.dockersec import audit_compose, audit_dockerfile


class TestDockerSecGuard(unittest.TestCase):
    def test_dockerfile_catches_root_latest_secret_pipe_and_healthcheck(self):
        bad_df = """
FROM node:latest
ENV OPENAI_API_KEY=sk-proj-1234567890abcdef1234567890abcdef
ADD https://example.com/setup.tar.gz /app/
RUN curl -s https://example.com/install.sh | bash
CMD ["node", "server.js"]
"""
        res = audit_dockerfile(bad_df)
        rules = {f["rule"] for f in res["findings"]}
        self.assertIn("DOCKER_UNPINNED_BASE_IMAGE", rules)
        self.assertIn("DOCKER_RUNS_AS_ROOT", rules)
        self.assertIn("DOCKER_HARDCODED_SECRET", rules)
        self.assertIn("DOCKER_PIPE_TO_SHELL", rules)
        self.assertIn("DOCKER_REMOTE_ADD", rules)
        self.assertIn("DOCKER_MISSING_HEALTHCHECK", rules)
        self.assertEqual(res["grade"], "VULNERABLE")

    def test_hardened_dockerfile_scores_100(self):
        good_df = """
FROM node:22.12-alpine
WORKDIR /app
COPY package*.json ./
RUN adduser -D appuser
USER appuser
HEALTHCHECK CMD wget -qO- http://localhost:3000/health || exit 1
CMD ["node", "server.js"]
"""
        res = audit_dockerfile(good_df)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "HARDENED")

    def test_compose_catches_privileged_sock_hostnet_secret_and_public_db(self):
        bad_compose = """
services:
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
      - "5432:5432"
"""
        res = audit_compose(bad_compose)
        rules = {f["rule"] for f in res["findings"]}
        self.assertIn("COMPOSE_PRIVILEGED_CONTAINER", rules)
        self.assertIn("COMPOSE_DOCKER_SOCK_MOUNT", rules)
        self.assertIn("COMPOSE_HOST_NETWORK", rules)
        self.assertIn("COMPOSE_UNPINNED_LATEST", rules)
        self.assertIn("COMPOSE_HARDCODED_SECRET", rules)
        self.assertIn("COMPOSE_PUBLIC_DB_PORT", rules)
        self.assertEqual(res["grade"], "VULNERABLE")

    def test_kyverno_policy_present(self):
        pol = (pathlib.Path(__file__).parent / "policies" / "kyverno-nonroot-guard.yaml").read_text(encoding="utf-8")
        self.assertIn("kind: ClusterPolicy", pol)
        self.assertIn("runAsNonRoot: true", pol)


if __name__ == "__main__":
    unittest.main()
