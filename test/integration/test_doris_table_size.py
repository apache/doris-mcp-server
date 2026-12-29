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
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""One real child over both transports, confined to the ephemeral CI database."""

import os
import secrets
from collections.abc import Iterator

import pymysql
import pytest

from test.integration.test_real_doris_transports import (
    RealDorisSettings,
    _call_domain_child,
    _discover_domain,
    _server_environment,
    _transport_client,
)
from test.table_size_contract import TABLE_SIZE_COLUMNS, TABLE_SIZE_SQL

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        "DORIS_CI_PORT" not in os.environ, reason="requires disposable Doris service"
    ),
]


@pytest.fixture(scope="module")
def reader() -> Iterator[RealDorisSettings]:
    """Only bootstrap and cleanup use the container's local root account."""
    port = int(os.environ["DORIS_CI_PORT"])
    suffix = secrets.token_hex(5)
    database = f"mcp_ci_{suffix}"
    user = f"reader_{suffix}"
    password = secrets.token_hex(16)
    settings = RealDorisSettings("127.0.0.1", port, user, password, database)
    with pymysql.connect(
        host=settings.host, port=port, user="root", autocommit=True
    ) as admin:
        with admin.cursor() as cursor:
            cursor.execute("SELECT @@version_comment")
            version = cursor.fetchone()[0]
            assert "4.1.3" in version, version
            print(f"Doris version: {version}")
            cursor.execute(f"CREATE DATABASE {database}")
            try:
                cursor.execute(
                    f"CREATE TABLE {database}.orders (id BIGINT) "
                    "DUPLICATE KEY(id) DISTRIBUTED BY HASH(id) BUCKETS 1"
                )
                cursor.execute(f"INSERT INTO {database}.orders VALUES (1), (2)")
                cursor.execute(f"CREATE USER '{user}' IDENTIFIED BY %s", (password,))
                try:
                    cursor.execute(
                        f"GRANT SELECT_PRIV ON {database}.orders TO '{user}'"
                    )
                    yield settings
                finally:
                    cursor.execute(f"DROP USER '{user}'")
            finally:
                cursor.execute(f"DROP DATABASE {database}")


def _read_stats(reader: RealDorisSettings) -> dict:
    with (
        pymysql.connect(
            host=reader.host,
            port=reader.port,
            user=reader.user,
            password=reader.password,
            database=reader.database,
            cursorclass=pymysql.cursors.DictCursor,
        ) as connection,
        connection.cursor() as cursor,
    ):
        cursor.execute(TABLE_SIZE_SQL, (reader.database, "orders"))
        assert tuple(field[0] for field in cursor.description) == TABLE_SIZE_COLUMNS
        (row,) = cursor.fetchall()
        return row


def test_table_size_sql_contract(reader: RealDorisSettings) -> None:
    row = _read_stats(reader)
    assert row["TABLE_SCHEMA"] == reader.database
    assert row["TABLE_NAME"] == "orders"
    for name in ("TABLE_ROWS", "DATA_LENGTH", "INDEX_LENGTH"):
        if row[name] is not None:
            int(row[name])


@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_table_size_via_mcp(reader: RealDorisSettings, transport: str) -> None:
    env = _server_environment(reader, user=reader.user, password=reader.password)
    async with _transport_client(transport, env, read_timeout_seconds=60) as client:
        manifest = await _discover_domain(client, "doris_catalog")
        before = _read_stats(reader)
        result = await _call_domain_child(
            client,
            domain="doris_catalog",
            child_tool="get_table_size",
            arguments={"database": reader.database, "table": "orders"},
            manifest_version=manifest["manifest_version"],
        )
        after = _read_stats(reader)

    assert result["status"] == "success"
    data = result["data"]
    assert data["table"] == "orders"
    assert data["database"] == reader.database
    # Statistics may refresh between the SQL and MCP calls.
    for field, column in (
        ("row_count", "TABLE_ROWS"),
        ("data_size_bytes", "DATA_LENGTH"),
        ("index_size_bytes", "INDEX_LENGTH"),
    ):
        assert data[field] in {
            int(row[column]) if row[column] is not None else None
            for row in (before, after)
        }
    size = data["data_size_bytes"]
    assert data["total_size_bytes"] == (
        None if size is None else size + (data["index_size_bytes"] or 0)
    )
