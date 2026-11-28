"""CLI for MCP App UI Bridge."""
import argparse
import json
from .core import McpAppManifest


def main():
    parser = argparse.ArgumentParser(description="Compile MCP App ui:// manifest and CSP sandbox policy")
    parser.add_argument("--uri", default="ui://demo/widget", help="ui:// resource URI")
    parser.add_argument("--title", default="Demo MCP App", help="Widget title")
    parser.add_argument("--nonce", default="demoNonce123", help="CSP script nonce")
    args = parser.parse_args()

    manifest = McpAppManifest(uri=args.uri, title=args.title, allowed_tools=["ping"])
    print(json.dumps({
        "descriptor": manifest.to_resource_descriptor(),
        "csp": manifest.build_csp_header(nonce=args.nonce),
    }, indent=2))


if __name__ == "__main__":
    main()
