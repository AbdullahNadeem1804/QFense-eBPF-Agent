# Contributing to QFense

QFense is a research prototype. Contributions that improve correctness,
reproducibility or documentation are welcome; features that widen the
supported surface are discussed first in an issue.

## Reporting a problem

Open an issue with:

- the kernel version (`uname -r`), distribution and architecture;
- the agent image digest (`docker inspect --format '{{index .RepoDigests 0}}'`);
- the exact command that failed;
- the relevant slice of the loader or bridge log.

Security issues: do not open a public issue. Email the maintainer first.

## Development setup

```bash
git clone https://github.com/AbdullahNadeem1804/QFense-eBPF-Agent
cd QFense-eBPF-Agent
make -C core-agent
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

## Tests

Every change must keep the existing suites green:

```bash
for d in tests/phase0 tests/phase1 tests/phase2 tests/phase3 tests/phase4 tests/phase5 tests/phase7; do
  (cd "$d" && ./run_tests.sh) || exit 1
done
```

If you change the event schema, add a test that validates both the writer and
the reader against `schemas/event-v1.2.schema.json`.

## Pull requests

- One logical change per pull request.
- Include the test that would have caught the bug.
- Update the relevant document under `docs/` in the same pull request.
- Do not commit generated binaries (`loader`, `*.bpf.o`, `vmlinux.h`), databases
  or logs; they are gitignored.
- By contributing you agree that your contribution is licensed under MIT.
