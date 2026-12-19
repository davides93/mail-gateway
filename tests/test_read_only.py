from unittest.mock import Mock

from mailgw_proxy.mcp import READ_ONLY_TOOLS, TOOL_SCHEMA, McpProxy


def test_read_only_enforced_on_discovery_and_direct_calls():
    client = Mock()
    client.call.return_value = {"enabled_tools": list(TOOL_SCHEMA)}
    proxy = McpProxy(client, Mock(), read_only=True)
    listing = proxy.handle({"id": 1, "method": "tools/list"})
    assert {t["name"] for t in listing["result"]["tools"]} == READ_ONLY_TOOLS
    client.call.reset_mock()
    for name in ("create_draft", "save_attachment"):
        response = proxy.handle(
            {"id": 2, "method": "tools/call", "params": {"name": name, "arguments": {}}}
        )
        assert response["result"]["isError"]
    client.call.assert_not_called()
    client.call.return_value = {
        "accounts": [{"account_id": "work"}, {"account_id": "home"}]
    }
    assert len(proxy.call_tool("list_accounts", {})["accounts"]) == 2
    client.call.assert_called_once_with("list_accounts", {})
