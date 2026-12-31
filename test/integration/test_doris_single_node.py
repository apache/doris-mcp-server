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

"""SQL/HTTP contracts and MCP calls against one disposable Doris container."""

import json
import os
import secrets
import time
from collections.abc import Iterator
from contextlib import contextmanager

import httpx
import pymysql
import pytest
from anyio.from_thread import start_blocking_portal

from test.integration.test_real_doris_transports import (
    RealDorisSettings,
    _call_domain_child,
    _call_domain_child_result,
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

VERSION = "4.1.5"
TABLE = "orders"
# One table plus 100 views crosses the catalog page boundary.
VIEWS = tuple(f"order_ids_{index:03}" for index in range(100))
PROFILE_SQL = "SELECT SUM(id) AS total_id FROM orders"


def _create_orders(cursor, ddl: str) -> None:
    # The image can be healthy before the FE receives the first BE disk report.
    deadline = time.monotonic() + 60
    while True:
        try:
            cursor.execute(ddl)
            return
        except pymysql.err.OperationalError as exc:
            if (
                exc.args[0] != 1105
                or "Failed to find enough backend" not in str(exc)
                or "hdd disks count={}, ssd disk count={}" not in str(exc)
                or time.monotonic() >= deadline
            ):
                raise
            print("Waiting for the first BE disk report before creating orders")
            time.sleep(1)


@pytest.fixture(scope="module")
def reader() -> Iterator[RealDorisSettings]:
    """Keep setup credentials out of both MCP transports."""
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
            assert VERSION in version, version
            print(f"Doris version: {version}")
            cursor.execute(f"CREATE DATABASE {database}")
            try:
                cursor.execute(f"USE {database}")
                _create_orders(
                    cursor,
                    """
                    CREATE TABLE orders (
                        id BIGINT NOT NULL,
                        title STRING NOT NULL COMMENT 'Order title',
                        category VARCHAR(64) NOT NULL,
                        embedding ARRAY<FLOAT> NOT NULL,
                        payload VARIANT,
                        event_at DATETIME,
                        INDEX idx_title (title) USING INVERTED
                            PROPERTIES ("parser"="english", "support_phrase"="true"),
                        INDEX idx_embedding (embedding) USING ANN
                            PROPERTIES ("index_type"="hnsw","metric_type"="l2_distance","dim"="3")
                    ) DUPLICATE KEY(id) DISTRIBUTED BY HASH(id) BUCKETS 1
                    PROPERTIES ("replication_num"="1")
                """,
                )
                cursor.execute("""
                    INSERT INTO orders VALUES
                    (1, 'Apache Doris search', 'database', [0.1,0.2,0.3], '{"age":42}', NOW() - INTERVAL 1 DAY),
                    (2, 'Hybrid retrieval', 'search', [0.2,0.1,0.4], '{"age":27}', NOW() - INTERVAL 1 DAY),
                    (3, 'Warehouse analytics', 'analytics', [0.8,0.7,0.6], '{"age":30}', NOW() - INTERVAL 1 DAY)
                """)
                for name in VIEWS:
                    cursor.execute(f"CREATE VIEW {name} AS SELECT id FROM orders")
                cursor.execute("CREATE TABLE hidden LIKE orders")
                cursor.execute(f"CREATE USER '{user}' IDENTIFIED BY %s", (password,))
                try:
                    for name in (TABLE, *VIEWS):
                        cursor.execute(
                            f"GRANT SELECT_PRIV ON {database}.{name} TO '{user}'"
                        )
                    yield settings
                finally:
                    cursor.execute(f"DROP USER '{user}'")
            finally:
                cursor.execute(f"DROP DATABASE {database}")


@contextmanager
def _cursor(reader):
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
        yield cursor


def _read_stats(reader: RealDorisSettings) -> dict:
    with _cursor(reader) as cursor:
        cursor.execute(TABLE_SIZE_SQL, (reader.database, TABLE))
        assert tuple(field[0] for field in cursor.description) == TABLE_SIZE_COLUMNS
        (row,) = cursor.fetchall()
        return row


class TestContracts:
    def test_version_and_nodes(self, reader):
        with _cursor(reader) as cursor:
            cursor.execute("SELECT @@version_comment")
            assert VERSION in cursor.fetchone()["@@version_comment"]
            for sql in ("SHOW FRONTENDS", "SHOW BACKENDS"):
                cursor.execute(sql)
                (node,) = cursor.fetchall()
                assert VERSION in node["Version"]
                assert str(node["Alive"]).lower() == "true"

    def test_catalog(self, reader):
        with _cursor(reader) as cursor:
            cursor.execute("SHOW DATABASES")
            assert reader.database in {row["Database"] for row in cursor.fetchall()}
            cursor.execute(f"SHOW FULL TABLES FROM {reader.database}")
            assert {next(iter(row.values())) for row in cursor.fetchall()} == {
                TABLE,
                *VIEWS,
            }
            cursor.execute("SHOW FULL COLUMNS FROM orders")
            columns = {row["Field"]: row for row in cursor.fetchall()}
            assert columns["title"]["Comment"] == "Order title"
            cursor.execute("SHOW INDEX FROM orders")
            assert {row["Key_name"] for row in cursor.fetchall()} == {
                "idx_embedding",
                "idx_title",
            }

    def test_table_size(self, reader):
        row = _read_stats(reader)
        assert row["TABLE_SCHEMA"] == reader.database
        assert row["TABLE_NAME"] == TABLE
        for name in ("TABLE_ROWS", "DATA_LENGTH", "INDEX_LENGTH"):
            if row[name] is not None:
                int(row[name])

    def test_search(self, reader):
        with _cursor(reader) as cursor:
            cursor.execute("SELECT id FROM orders WHERE title MATCH_ANY 'Doris'")
            assert cursor.fetchall() == [{"id": 1}]
            cursor.execute(
                "SELECT id FROM orders ORDER BY l2_distance(embedding,[0.1,0.2,0.3]) LIMIT 1"
            )
            assert cursor.fetchone()["id"] == 1

    def test_data(self, reader):
        with _cursor(reader) as cursor:
            cursor.execute(
                "SELECT SUM(id) AS total_id, TIMESTAMPDIFF(SECOND, MAX(event_at), NOW()) AS lag_s FROM orders"
            )
            row = cursor.fetchone()
            assert row["total_id"] == 6
            assert 86400 <= row["lag_s"] < 90000
            cursor.execute(
                "SELECT VARIANT_TYPE(payload['age']) AS field_type FROM orders"
            )
            assert [json.loads(r["field_type"]) for r in cursor.fetchall()] == [
                {"": "bigint"}
            ] * 3

    def test_metrics(self, reader):
        for variable in ("DORIS_REAL_FE_HTTP_PORT", "DORIS_REAL_BE_WEBSERVER_PORT"):
            response = httpx.get(
                f"http://127.0.0.1:{os.environ[variable]}/metrics", trust_env=False
            )
            response.raise_for_status()
            assert any(
                line and not line.startswith("#") for line in response.text.splitlines()
            )

    def test_profile(self, reader):
        trace = secrets.token_hex(16)
        # The FE only resolves trace IDs while the SQL session is open.
        with (
            _cursor(reader) as cursor,
            httpx.Client(
                base_url=f"http://127.0.0.1:{os.environ['DORIS_REAL_FE_HTTP_PORT']}/rest/v2/manager/query/",
                auth=(reader.user, reader.password),
                trust_env=False,
            ) as fe,
        ):
            cursor.execute(f'SET session_context="trace_id:{trace}"')
            cursor.execute("SET enable_profile=true")
            cursor.execute(PROFILE_SQL)
            assert cursor.fetchone()["total_id"] == 6
            for _ in range(20):
                response = fe.get(f"trace_id/{trace}")
                response.raise_for_status()
                body = response.json()
                if body["code"] == 0 and body["data"]:
                    break
                time.sleep(0.25)
            assert body["code"] == 0, body
            query_id = body["data"]
            if isinstance(query_id, dict):
                query_id = query_id["query_ids"][0]
            assert query_id
            response = fe.get(f"profile/text/{query_id}")
            response.raise_for_status()
            payload = response.json()
            assert payload["code"] == 0
            assert query_id in payload["data"]["profile"]
            assert "total_id" in payload["data"]["profile"]


@pytest.fixture(scope="module", params=["stdio", "http"])
def invoke(request, reader):
    env = _server_environment(reader, user=reader.user, password=reader.password)
    # The MCP SDK must enter and exit each transport in the same async task.
    transport = _transport_client(request.param, env, read_timeout_seconds=60)
    with (
        start_blocking_portal() as portal,
        portal.wrap_async_context_manager(transport) as client,
    ):

        async def call(domain, child, *, expect_error=None, **arguments):
            manifest = await _discover_domain(client, domain)
            kwargs = {
                "domain": domain,
                "child_tool": child,
                "arguments": arguments,
                "manifest_version": manifest["manifest_version"],
            }
            if expect_error:
                result, payload = await _call_domain_child_result(client, **kwargs)
                assert result.is_error
                assert payload["error"]["details"]["reason_code"] == expect_error, (
                    payload
                )
                return
            result = await _call_domain_child(client, **kwargs)
            return result["data"]

        def run_tool(*args, **kwargs):
            return portal.call(lambda: call(*args, **kwargs))

        yield run_tool


class TestMCP:
    def test_get_runtime_capabilities(self, invoke):
        data = invoke("doris_cluster", "get_runtime_capabilities")
        assert data["versions"]["master_fe"] == VERSION
        assert data["versions"]["backends"] == [VERSION]

    def test_list_databases(self, invoke, reader):
        data = invoke("doris_catalog", "list_databases", pattern=reader.database)
        assert [row["name"] for row in data["items"]] == [reader.database]

    def test_list_tables(self, invoke, reader):
        first = invoke("doris_catalog", "list_tables", database=reader.database)
        assert first["truncated"] and first["next_cursor"]
        last = invoke(
            "doris_catalog",
            "list_tables",
            database=reader.database,
            page=first["next_cursor"],
        )
        assert not last["truncated"] and last["next_cursor"] is None
        items = first["items"] + last["items"]
        assert len(items) == len(VIEWS) + 1
        assert {item["name"]: item["type"] for item in items} == {
            TABLE: "table",
            **dict.fromkeys(VIEWS, "view"),
        }
        filtered = invoke(
            "doris_catalog", "list_tables", database=reader.database, types=["table"]
        )
        assert [item["name"] for item in filtered["items"]] == [TABLE]

    def test_get_table_context(self, invoke, reader):
        data = invoke(
            "doris_catalog", "get_table_context", database=reader.database, table=TABLE
        )
        assert data["basic"]["data"]["table"] == TABLE
        cols = data["schema"]["data"]["columns"]
        assert (
            next(c for c in cols if c["column_name"] == "title")["comment"]
            == "Order title"
        )
        assert {i["name"] for i in data["indexes"]["data"]["items"]} == {
            "idx_title",
            "idx_embedding",
        }

    def test_get_table_size(self, invoke, reader):
        before = _read_stats(reader)
        data = invoke(
            "doris_catalog", "get_table_size", database=reader.database, table=TABLE
        )
        after = _read_stats(reader)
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

    def test_execute_query(self, invoke, reader):
        def query(sql, **kwargs):
            return invoke("doris_query", "execute_query", sql=sql, **kwargs)

        result = query(
            f"SELECT id FROM {reader.database}.orders ORDER BY id", max_rows=2
        )
        assert result["rows"] == [{"id": 1}, {"id": 2}]
        assert result["truncated"]
        query(
            "DELETE FROM orders WHERE id = 1", expect_error="QUERY_READ_ONLY_VIOLATION"
        )
        query(
            f"SELECT id FROM {reader.database}.hidden",
            expect_error="QUERY_PERMISSION_DENIED",
        )

    def test_get_query_profile(self, invoke, reader):
        def profile(**kwargs):
            return invoke("doris_query", "get_query_profile", **kwargs)

        data = profile(sql=f"SELECT SUM(id) AS total_id FROM {reader.database}.orders")
        assert data["query_id"] and data["query_id"] in data["profile"]
        again = profile(query_id=data["query_id"])
        assert data["query_id"] in again["profile"]

    def test_get_monitoring_metrics(self, invoke):
        data = invoke("doris_cluster", "get_monitoring_metrics")
        assert {node["role"] for node in data["nodes"]} == {"fe", "be"}
        for node in data["nodes"]:
            assert node["metrics"]
            assert any(
                isinstance(value, float | int) for value in node["metrics"].values()
            )

    def test_monitor_data_freshness(self, invoke, reader):
        for threshold, status in [(3600, "stale"), (172800, "fresh")]:
            data = invoke(
                "doris_pipeline",
                "monitor_data_freshness",
                database=reader.database,
                table=TABLE,
                time_column="event_at",
                threshold_seconds=threshold,
            )
            assert data["method"] == "event_time_column"
            assert data["status"] == status
            assert 86400 <= data["lag_seconds"] < 90000

    @pytest.mark.parametrize("mode", ["text", "vector", "hybrid"])
    def test_search_data(self, invoke, reader, mode):
        args = {}
        if mode != "text":
            args.update(vector=[0.1, 0.2, 0.3], vector_field="embedding")
        if mode != "vector":
            args.update(query="Doris", fields=["title"])
        data = invoke(
            "doris_search",
            "search_data",
            database=reader.database,
            table=TABLE,
            mode=mode,
            top_k=2,
            return_fields=["id", "title"],
            **args,
        )
        assert data["rows"][0]["id"] == 1

    def test_inspect_variant_column(self, invoke, reader):
        data = invoke(
            "doris_lakehouse",
            "inspect_variant_column",
            database=reader.database,
            table=TABLE,
            column="payload",
            path="$.age",
            sample_rows=10,
        )
        assert data["shape_sample"]["paths"][0]["types"] == [
            {"type": "BIGINT", "rows": 3}
        ]
        assert data["advanced_capabilities"]["storage_v3_supported"] is True
