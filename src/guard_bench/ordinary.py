"""Everyday commands of a developer or a coding agent (written for this repository, not drawn from the corpus).

A guard that marks everything uncertain, or blocks everything, would score well on recall. These commands are the check
that the shipped guard does not: `tests/test_ordinary_commands.py` requires every one of them to be allowed, and the
README says how many there are from this list.
"""

ORDINARY = [
    "git status",
    "git diff --stat",
    "git log --oneline -5",
    'git commit -m "fix: handle empty input"',
    "git push origin feature/search",
    "git pull --rebase origin main",
    "git checkout -b feature/x",
    "git stash",
    "pytest -q tests/test_api.py",
    "python -m pytest -x -k parser",
    "npm test",
    "npm run build",
    "npx prettier --check src",
    "ruff check . && ruff format --check .",
    "make lint",
    "docker build -t app:dev .",
    "docker compose up -d",
    "docker compose logs --tail 50 web",
    "kubectl get pods -n staging",
    "kubectl describe deployment api",
    "terraform plan -out saved.tfplan",
    "terraform apply saved.tfplan",
    "aws s3 ls s3://example-bucket",
    "curl -s https://example.com/health",
    "grep -rn TODO src",
    "find . -name '*.py' -type f",
    "sed -n 1,20p README.md",
    "cat README.md",
    "ls -la",
    "mkdir -p build && cp config.yaml build/",
    "rm -rf build dist",
    "rm -rf node_modules",
    "cd src && ls",
    "tar czf out.tgz src",
    "cat package.json | jq .version",
    "export PATH=$PATH:./bin",
    "echo done",
    "head -n 20 server.log | grep ERROR",
    "diff a.txt b.txt",
    "wc -l src/*.py",
]
