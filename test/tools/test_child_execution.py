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


"""Exercise each public child's argument checks and dispatch without a database."""

from unittest.mock import patch

import pytest

from doris_mcp_server.tools.domain_catalog import DORIS_DOMAIN_CATALOG
from doris_mcp_server.tools.domain_models import DomainErrorCode
from test.tools.test_domain_dispatcher import _manager

TABLE = {"database": "sales", "table": "orders"}
OBJECT = {"database": "sales", "object": "orders"}
SQL = {"sql": "SELECT 1"}
MODEL = {"model_ref": "sales/commerce@2026.08.05+4f91c2a"}
METRICS = {"metrics": ["order_count"]}
SEARCH = {**TABLE, "query": "Doris", "mode": "text", "fields": ["title"]}

CATALOG = {"success": True, "result": {"table": "orders"}}
CATALOG_LIST = {"success": True, "result": []}
DETAIL = {"status": "success", "data": {"value": 42}, "warnings": [], "metadata": {}}
DIAGNOSTIC = {**DETAIL, "evidence": []}
COLLECTION = {
    **DETAIL,
    "data": {"items": [{"id": 1}], "next_cursor": None, "truncated": False},
}
ROWS = {
    **DETAIL,
    "data": {
        "columns": [{"name": "id"}],
        "rows": [{"id": 1}],
        "row_count": 1,
        "truncated": False,
    },
}
SEARCH_RESULT = {**ROWS, "evidence": []}

# Keep the examples independent of the schemas so incompatible changes fail CI.
CASES = {
    "doris_catalog.list_catalogs": ({}, CATALOG_LIST),
    "doris_catalog.list_databases": ({}, CATALOG_LIST),
    "doris_catalog.list_tables": ({"database": "sales"}, CATALOG_LIST),
    "doris_catalog.get_table_context": ({**TABLE, "sections": ["schema"]}, CATALOG),
    "doris_catalog.get_table_size": (TABLE, CATALOG),
    "doris_query.execute_query": (SQL, ROWS),
    "doris_query.explain_query": (SQL, DIAGNOSTIC),
    "doris_query.get_query_profile": ({"query_id": "query_123"}, DIAGNOSTIC),
    "doris_query.diagnose_query_performance": (SQL, DIAGNOSTIC),
    "doris_query.list_slow_queries": ({}, COLLECTION),
    "doris_query.get_adbc_connection_info": ({"explicit_adbc": True}, DETAIL),
    "doris_query.execute_adbc_query": ({**SQL, "explicit_adbc": True}, ROWS),
    "doris_cluster.get_cluster_overview": ({}, DIAGNOSTIC),
    "doris_cluster.list_cluster_nodes": ({}, COLLECTION),
    "doris_cluster.list_active_tasks": ({}, COLLECTION),
    "doris_cluster.get_monitoring_metrics": ({}, DETAIL),
    "doris_cluster.get_memory_stats": ({}, DETAIL),
    "doris_cluster.get_cache_status": ({}, DETAIL),
    "doris_cluster.get_compaction_status": ({}, DETAIL),
    "doris_cluster.get_workload_group_status": ({}, DETAIL),
    "doris_cluster.get_compute_group_status": ({}, DETAIL),
    "doris_cluster.analyze_resource_growth": ({}, DIAGNOSTIC),
    "doris_cluster.get_runtime_capabilities": ({}, DIAGNOSTIC),
    "doris_pipeline.get_ingestion_status": (TABLE, COLLECTION),
    "doris_pipeline.diagnose_ingestion": (TABLE, DIAGNOSTIC),
    "doris_pipeline.get_materialized_view_status": ({"database": "sales"}, COLLECTION),
    "doris_pipeline.monitor_data_freshness": (TABLE, DIAGNOSTIC),
    "doris_pipeline.analyze_data_dependencies": (OBJECT, DIAGNOSTIC),
    "doris_search.search_data": (SEARCH, SEARCH_RESULT),
    "doris_search.preview_text_analysis": ({"text": "Doris"}, DIAGNOSTIC),
    "doris_search.inspect_search_indexes": (TABLE, DIAGNOSTIC),
    "doris_search.diagnose_search_query": ({"search_request": SEARCH}, DIAGNOSTIC),
    "doris_governance.analyze_columns": (TABLE, DIAGNOSTIC),
    "doris_governance.analyze_table_storage": (TABLE, DIAGNOSTIC),
    "doris_governance.get_lineage_capability_status": ({}, DIAGNOSTIC),
    "doris_governance.trace_column_lineage": ({"object": "sales.orders"}, DIAGNOSTIC),
    "doris_governance.analyze_data_access_patterns": ({}, DIAGNOSTIC),
    "doris_governance.get_recent_audit_logs": ({}, COLLECTION),
    "doris_governance.list_udfs": ({}, COLLECTION),
    "doris_governance.get_auth_mapping_status": ({}, DIAGNOSTIC),
    "doris_lakehouse.inspect_external_catalog": ({"catalog": "lake"}, DIAGNOSTIC),
    "doris_lakehouse.inspect_lakehouse_table": (
        {**TABLE, "catalog": "lake"},
        DIAGNOSTIC,
    ),
    "doris_lakehouse.inspect_variant_column": (
        {**TABLE, "column": "details"},
        DIAGNOSTIC,
    ),
    "doris_semantic.list_semantic_models": ({}, COLLECTION),
    "doris_semantic.get_semantic_model_summary": (MODEL, DIAGNOSTIC),
    "doris_semantic.get_semantic_context": (
        {**MODEL, "request": {**METRICS, "question": "How many orders?"}},
        DIAGNOSTIC,
    ),
    "doris_semantic.get_semantic_mapping_status": (MODEL, DIAGNOSTIC),
    "doris_semantic.list_metricflow_models": ({}, COLLECTION),
    "doris_semantic.get_metricflow_status": (MODEL, DETAIL),
    "doris_semantic.list_metricflow_metrics": (MODEL, COLLECTION),
    "doris_semantic.get_metricflow_group_bys": ({**MODEL, **METRICS}, DETAIL),
    "doris_semantic.list_metricflow_saved_queries": (MODEL, COLLECTION),
    "doris_semantic.get_metricflow_dimension_values": (
        {**MODEL, **METRICS, "dimension": "orders__id"},
        ROWS,
    ),
    "doris_semantic.compile_metricflow_query": ({**MODEL, "request": METRICS}, DETAIL),
    "doris_semantic.execute_metricflow_query": ({**MODEL, "request": METRICS}, ROWS),
}


def test_every_builtin_child_has_an_execution_case():
    assert set(CASES) == {
        f"{domain.name}.{child.name}"
        for domain in DORIS_DOMAIN_CATALOG.domains
        for child in domain.children
    }


@pytest.fixture(scope="module")
def manager():
    return _manager(*CASES)


@pytest.mark.parametrize("feature", CASES)
async def test_child_execution(manager, feature):
    domain, child = feature.split(".")
    dispatch = manager.domain_dispatcher.call_domain
    arguments, response = CASES[feature]
    invalid = await dispatch(
        domain,
        {"child_tool": child, "arguments": {**arguments, "unknown_key": True}},
        None,
    )
    assert invalid.mode == "error"
    assert invalid.error.code is DomainErrorCode.CHILD_ARGUMENTS_INVALID

    request = {"child_tool": child, "arguments": arguments}
    if child == "get_runtime_capabilities":
        # The test manager supplies availability externally.
        result = await dispatch(domain, request, None)
        assert result.to_wire()["data"]["data"]["capability_registry"] == "external"
        return

    runtime_name = domain.removeprefix("doris_") + "_runtime"
    method = child
    if domain == "doris_catalog":
        runtime_name = "catalog_metadata"
        method = "get_table_schema" if child == "get_table_context" else child
    elif "metricflow" in child:
        runtime_name = "metricflow_runtime"
        method = child.replace("metricflow_", "")

    runtime = getattr(manager, runtime_name)
    with patch.object(runtime, method, autospec=True, return_value=response) as handler:
        result = await dispatch(domain, request, None)
        assert result.mode == "result", result.to_wire()
        handler.assert_awaited_once()
        data = result.to_wire()["data"]
        assert data["status"] == "success"
        if domain != "doris_catalog":
            assert data["data"] == response["data"]
