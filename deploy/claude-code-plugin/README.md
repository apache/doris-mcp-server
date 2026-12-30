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

# Claude Code Plugin for Apache Doris MCP Server

This directory is a ready-made Claude Code plugin that connects Claude Code to
a self-hosted Apache Doris (or VeloDB) cluster through `doris-mcp-server`
`1.0.0` over Streamable HTTP on loopback (`http://127.0.0.1:3000/mcp`).

## Prerequisites

1. Run `doris-mcp-server` as a local service (see
   [systemd deployment](../../docs/operations/deployment.md#systemd-service-deployment)
   or [Docker deployment](../../docs/operations/deployment.md#docker)) with
   `ENABLE_TOKEN_AUTH=true`.
2. Export the bearer token configured on the server (`TOKEN_ADMIN` or another
   `TOKEN_<ID>`):

```bash
export DORIS_MCP_TOKEN='<your-generated-token>'
```

## Option A: Load as a Claude Code plugin

```bash
claude --plugin-dir ./deploy/claude-code-plugin
```

Claude Code reads `.claude-plugin/plugin.json` and `.mcp.json`, registering the
`doris` Streamable HTTP server with bearer authentication.

## Option B: Register directly with the Claude CLI

```bash
claude mcp add --transport http doris http://127.0.0.1:3000/mcp \
  --header "Authorization: Bearer ${DORIS_MCP_TOKEN}"
```

## Option C: Local stdio without a background daemon

Copy `.mcp.stdio.json` to `.mcp.json` in your project (or merge it into
`~/.claude.json`) and export `DORIS_HOST`, `DORIS_USER`, and `DORIS_PASSWORD`.
Note that `stdio` launches a dedicated `doris-mcp-server` child process per
session instead of sharing a single systemd/Docker service.
