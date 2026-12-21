<!--
Licensed to the Apache Software Foundation (ASF) under one
or more contributor license agreements.  See the NOTICE file
distributed with this work for additional information
regarding copyright ownership.  The ASF licenses this file
to you under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance
with the License.  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.
-->

# Apache Doris MCP Server

These instructions apply throughout this repository. See the
[contributing guide](docs/development/contributing.md) for the full test and
release procedures.

## Development and verification

- Use Python 3.12 or newer. CI uses 3.12. Set up the development environment
  with `uv sync --frozen --group dev`.
- Start with tests for the affected behavior. Run `uv run pytest -q -W error`
  for the full suite and follow [.github/workflows/ci.yml](.github/workflows/ci.yml)
  for quality, coverage, packaging and MCP conformance checks.
- Keep built-in tools read-only. Enforce authorization and input limits at
  execution time, including when a caller bypasses discovery. Use only an
  authorized test cluster for real Doris tests. Keep secrets out of fixtures,
  logs and PR descriptions.

## Dependency updates

`pyproject.toml` defines the version ranges that pip reads from the wheel.
Docker installs the generated `requirements.txt`. Only installations that
consume `uv.lock` get its exact resolutions.

| Change | How to handle it |
| --- | --- |
| Routine bug fix or performance improvement | Prefer a targeted lock update within the existing supported range. |
| Security fix in a direct runtime dependency | Raise the lower bound in `[project].dependencies` to a verified patched version and refresh the lock. Preserve compatible upper bounds and allow later patches. |
| Transitive security fix | Trace the parent chain with `uv tree --frozen --invert --package NAME`. Audit the installed wheel environment. Prefer a fixed parent release and add a direct constraint only when needed to exclude affected versions. |
| Major version change | Review upstream migration notes and validate affected user workflows, configuration and optional features before merging. |
| Development tools | Prefer a lock-only update. Keep tools out of runtime dependencies and smoke-test the affected commands. |

For each update, inspect the full lock diff for unrelated changes, downgrades
and Python-specific resolutions. Check which extras use the package. The
`dev` dependency group used in CI and the optional `dev` extra install
different tools. Use `uv sync --frozen --extra dev` in a separate environment
when testing the extra.

When changing declared requirements, regenerate both manifests with
`make export-requirements` and refresh `uv.lock` with `uv lock`. For a new
runtime security floor, update `SECURE_RUNTIME_FLOORS` in
`test/deployment/test_dependency_layers.py` and any affected deployment
assertions. Run `uv lock --check` and
`uv run pytest -q --no-cov test/deployment`.

For runtime changes, build with `uv build` and install the wheel in a clean
environment. Exercise the changed minimum versions using pip constraints,
run `pip check`, and verify the installed CLI and
`test/deployment/check_runtime_dependencies.py`. Record compatibility risks
and any untested installation paths in the PR.

## Documentation and pull requests

- Regenerate `docs/tool-registry.md` with `uv run python generate_tool_catalog.py`
  when the runtime catalog changes. Verify it with the same command plus
  `--check`.
- Keep English and Simplified Chinese user documentation aligned. Update
  `CHANGELOG.md` for user-visible or release-engineering changes.
- Use English commit subjects and PR descriptions. Check the diff against
  the latest target branch and include verification results.
- Resolve conflicts on the original PR branch. Recheck the current head
  after a rebase and wait for all required CI checks before merging.
