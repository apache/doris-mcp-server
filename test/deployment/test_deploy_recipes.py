# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""Contract tests for Claude Code plugin and systemd deployment recipes."""

from __future__ import annotations

import json
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
CLAUDE_PLUGIN_DIR = REPOSITORY_ROOT / "deploy" / "claude-code-plugin"
SYSTEMD_DIR = REPOSITORY_ROOT / "deploy" / "systemd"


def test_claude_code_plugin_files_are_valid_and_use_placeholders() -> None:
    manifest = json.loads(
        (CLAUDE_PLUGIN_DIR / ".claude-plugin" / "plugin.json").read_text(
            encoding="utf-8"
        )
    )
    http_mcp = json.loads(
        (CLAUDE_PLUGIN_DIR / ".mcp.json").read_text(encoding="utf-8")
    )
    stdio_mcp = json.loads(
        (CLAUDE_PLUGIN_DIR / ".mcp.stdio.json").read_text(encoding="utf-8")
    )

    assert manifest["name"] == "doris-mcp-server"
    assert manifest["license"] == "Apache-2.0"

    doris_http = http_mcp["mcpServers"]["doris"]
    assert doris_http["type"] == "http"
    assert doris_http["url"] == "http://127.0.0.1:3000/mcp"
    assert doris_http["headers"]["Authorization"] == "Bearer ${DORIS_MCP_TOKEN}"

    doris_stdio = stdio_mcp["mcpServers"]["doris"]
    assert doris_stdio["command"] == "doris-mcp-server"
    assert doris_stdio["args"] == ["--transport", "stdio"]
    assert doris_stdio["env"]["MCP_TOOL_EXPOSURE_MODE"] == "hierarchical"
    assert doris_stdio["env"]["DORIS_PASSWORD"] == "${DORIS_PASSWORD}"


def test_systemd_recipe_files_align_on_user_paths_auth_and_logging() -> None:
    unit = (SYSTEMD_DIR / "doris-mcp-server.service").read_text(encoding="utf-8")
    env_example = (SYSTEMD_DIR / "doris-mcp-server.env.example").read_text(
        encoding="utf-8"
    )
    logrotate = (SYSTEMD_DIR / "doris-mcp-server.logrotate").read_text(
        encoding="utf-8"
    )
    grants = (SYSTEMD_DIR / "doris-readonly-grants.sql").read_text(encoding="utf-8")

    assert "User=doris-mcp" in unit
    assert "Group=doris-mcp" in unit
    assert "WorkingDirectory=/var/lib/doris-mcp-server" in unit
    assert "LogsDirectory=doris-mcp-server" in unit
    assert "EnvironmentFile=/etc/doris-mcp-server/doris-mcp-server.env" in unit
    assert "--transport http --host 127.0.0.1 --port 3000" in unit

    assert "SERVER_HOST=127.0.0.1" in env_example
    assert "SERVER_PORT=3000" in env_example
    assert "ENABLE_TOKEN_AUTH=true" in env_example
    assert "LOG_FILE_PATH=/var/log/doris-mcp-server/doris-mcp-server.log" in env_example
    assert "<replace-with-readonly-doris-password>" in env_example
    assert "<replace-with-generated-bearer-token>" in env_example

    assert "/var/log/doris-mcp-server/*.log" in logrotate
    assert "copytruncate" in logrotate
    assert "su doris-mcp doris-mcp" in logrotate

    assert "CREATE USER IF NOT EXISTS 'mcp_reader'@'127.0.0.1'" in grants
    assert "GRANT SELECT_PRIV" in grants
