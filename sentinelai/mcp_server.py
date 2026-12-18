import sys

from mcp.server import Server, ServerRequestContext
from mcp.server.stdio import stdio_server
from mcp.types import (
    CallToolRequestParams, CallToolResult, ListToolsResult, PaginatedRequestParams, TextContent, Tool, ToolAnnotations,
)
from pydantic import ValidationError

from sentinelai.case_evidence import CaseEvidence, CaseEvidenceLookup, EvidenceArguments
from sentinelai.records import InputError


READ_EVIDENCE = Tool(
    name="read_evidence",
    description="Read the event type and verified comparisons for one cited record in the selected case.",
    input_schema=EvidenceArguments.model_json_schema(),
    output_schema=CaseEvidence.model_json_schema(),
    annotations=ToolAnnotations(
        read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False,
    ),
)


async def serve_case_evidence(lookup: CaseEvidenceLookup) -> None:
    async def list_tools(_: ServerRequestContext, _params: PaginatedRequestParams | None) -> ListToolsResult:
        return ListToolsResult(tools=[READ_EVIDENCE])

    async def call_tool(_: ServerRequestContext, params: CallToolRequestParams) -> CallToolResult:
        try:
            if params.name != READ_EVIDENCE.name:
                raise InputError("Unavailable tool")
            arguments = EvidenceArguments.model_validate(params.arguments)
            record = lookup.read(arguments.record_id)
        except (InputError, ValidationError):
            print("SentinelAI MCP · evidence lookup rejected", file=sys.stderr)
            return CallToolResult(
                is_error=True, content=[TextContent(type="text", text="Evidence lookup rejected.")],
            )
        print("SentinelAI MCP · evidence lookup served", file=sys.stderr)
        return CallToolResult(
            content=[TextContent(type="text", text=record.model_dump_json())],
            structured_content=record.model_dump(mode="json"),
        )

    server = Server("sentinelai", version="1.0.0", on_list_tools=list_tools, on_call_tool=call_tool)
    async with stdio_server() as (incoming, outgoing):
        await server.run(incoming, outgoing, server.create_initialization_options())
