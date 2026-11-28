import unittest
from mcp_app_ui_bridge import BridgePolicyError, BridgePolicyValidator, McpAppManifest


class TestMcpAppUiBridge(unittest.TestCase):
    def test_valid_manifest_and_csp(self):
        m = McpAppManifest(
            uri="ui://metrics/latency-chart",
            title="Latency Chart",
            allowed_tools=["fetch_spans"],
            connect_domains=["https://telemetry.example.com"],
        )
        csp = m.build_csp_header(nonce="abc99")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("'nonce-abc99'", csp)
        self.assertIn("https://telemetry.example.com", csp)
        self.assertEqual(m.to_resource_descriptor()["mimeType"], "text/html;profile=mcp-app")

    def test_invalid_uri_and_http_origin_rejected(self):
        with self.assertRaises(BridgePolicyError):
            McpAppManifest(uri="http://bad/ui", title="Bad")
        with self.assertRaises(BridgePolicyError):
            McpAppManifest(uri="ui://app/x", title="X", connect_domains=["http://insecure.example.com"])

    def test_bridge_allows_declared_tool_and_blocks_undeclared(self):
        m = McpAppManifest(uri="ui://app/board", title="Board", allowed_tools=["list_items"])
        v = BridgePolicyValidator(m)
        ok = v.validate_inbound({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_items", "arguments": {}}})
        self.assertEqual(ok["method"], "tools/call")
        with self.assertRaises(BridgePolicyError):
            v.validate_inbound({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "delete_db", "arguments": {}}})

    def test_open_link_blocks_javascript_uri(self):
        m = McpAppManifest(uri="ui://app/view", title="View")
        v = BridgePolicyValidator(m)
        with self.assertRaises(BridgePolicyError):
            v.validate_inbound({"jsonrpc": "2.0", "id": 3, "method": "ui/open-link", "params": {"url": "javascript:alert(1)"}})

    def test_oversized_frame_rejected(self):
        m = McpAppManifest(uri="ui://app/view", title="View", max_frame_bytes=1024)
        v = BridgePolicyValidator(m)
        with self.assertRaises(BridgePolicyError):
            v.validate_inbound({"jsonrpc": "2.0", "id": 4, "method": "ui/message", "params": {"text": "a" * 2048}})


if __name__ == "__main__":
    unittest.main()
