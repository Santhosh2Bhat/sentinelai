import json
import os
import unittest
from copy import deepcopy
from unittest.mock import patch

from botocore import UNSIGNED
from botocore.config import Config
from botocore.session import Session
from botocore.stub import ANY, Stubber

from sentinelai.bedrock_model import BedrockModel, ModelError, TokenUsage


MODEL_ID = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
GLOBAL_MODEL_ID = "global.anthropic.claude-haiku-4-5-20251001-v1:0"
OPUS_MODEL_ID = "us.anthropic.claude-opus-5-5"
GLOBAL_OPUS_MODEL_ID = "global.anthropic.claude-opus-5-5"
MESSAGES = [
    {"role": "system", "content": "Use a read only tool."},
    {"role": "user", "content": "Explain this synthetic case."},
]
SEARCH_SCHEMA = {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}
TOOLS = [{"type": "function", "function": {
    "name": "search_guidance", "description": "Search vetted guidance.", "parameters": SEARCH_SCHEMA,
}}]
HANDOFF_SCHEMA = {"type": "object", "properties": {
    "evidence_ids": {"type": "array", "items": {"type": "string"}},
}, "required": ["evidence_ids"], "additionalProperties": False}


def tool_use(name, arguments, tool_id="tooluse_test"):
    return {"toolUse": {"toolUseId": tool_id, "name": name, "input": arguments}}


def completion(content):
    return {
        "output": {"message": {"role": "assistant", "content": content}},
        "stopReason": "tool_use" if any("toolUse" in block for block in content) else "end_turn",
        "usage": {"inputTokens": 40, "outputTokens": 10, "totalTokens": 50},
        "metrics": {"latencyMs": 1},
    }


class BedrockModelTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {
            "AWS_CONFIG_FILE": os.devnull,
            "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
            "AWS_EC2_METADATA_DISABLED": "true",
        }, clear=True))
        self.client = Session().create_client(
            "bedrock-runtime", region_name="us-east-1", config=Config(signature_version=UNSIGNED),
        )
        self.addCleanup(self.client.close)
        self.stubber = self.enterContext(Stubber(self.client))
        self.requests = []
        self.client.meta.events.register("before-parameter-build.bedrock-runtime.Converse", self.capture_request)
        self.model = BedrockModel(model="haiku-4.5", client=self.client)

    def capture_request(self, params, **_):
        self.requests.append(params)

    def test_default_opus_selects_tools_with_adaptive_thinking_and_auto_choice(self):
        model = BedrockModel(client=self.client)
        arguments = {"query": "inspection mode"}
        self.stubber.add_response("converse", completion([tool_use("search_guidance", arguments)]))

        result = model.chat(MESSAGES, tools=TOOLS)

        self.stubber.assert_no_pending_responses()
        self.assertEqual(model.model_name, OPUS_MODEL_ID)
        self.assertEqual(result["tool_calls"][0]["function"], {
            "name": "search_guidance", "arguments": arguments,
        })
        self.assertEqual(result["usage"], TokenUsage(input_tokens=40, output_tokens=10))
        request = self.requests[0]
        self.assertEqual(request["modelId"], OPUS_MODEL_ID)
        self.assertEqual(request["system"], [{"text": MESSAGES[0]["content"]}])
        self.assertEqual(request["messages"], [{"role": "user", "content": [{"text": MESSAGES[1]["content"]}]}])
        self.assertEqual(request["inferenceConfig"], {"maxTokens": 4096})
        self.assertEqual(request["additionalModelRequestFields"], {
            "thinking": {"type": "adaptive"}, "output_config": {"effort": "medium"},
        })
        self.assertEqual(request["toolConfig"]["toolChoice"], {"auto": {}})
        tool = request["toolConfig"]["tools"][0]["toolSpec"]
        self.assertEqual(tool["name"], "search_guidance")
        self.assertEqual(tool["inputSchema"]["json"], SEARCH_SCHEMA)
        self.assertNotIn("outputConfig", request)

    def test_global_opus_scope_uses_the_global_profile_in_the_existing_client_region(self):
        model = BedrockModel(client=self.client, inference_scope="global")
        self.stubber.add_response("converse", completion([tool_use("search_guidance", {"query": "mode"})]))

        model.chat(MESSAGES, tools=TOOLS)

        self.stubber.assert_no_pending_responses()
        self.assertEqual(model.model_name, GLOBAL_OPUS_MODEL_ID)
        self.assertEqual(self.client.meta.region_name, "us-east-1")
        self.assertEqual(self.requests[0]["modelId"], GLOBAL_OPUS_MODEL_ID)
        self.assertEqual(self.requests[0]["toolConfig"]["toolChoice"], {"auto": {}})

    def test_native_opus_handoff_copies_schema_and_returns_only_json_text(self):
        schema = {
            "type": "object",
            "properties": {
                "check": {"type": "string", "enum": ["review_cited_records"]},
                "evidence_ids": {
                    "type": "array", "items": {"type": "string", "enum": ["r001", "r002"]},
                    "minItems": 1, "maxItems": 8, "description": "Cite available records.",
                },
                "guidance_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 0},
            },
            "required": ["check", "evidence_ids", "guidance_ids"],
            "additionalProperties": False,
            "$defs": {"nested": {"type": "array", "items": {"type": "string"}, "maxItems": 2}},
        }
        original = deepcopy(schema)
        wire_schema = deepcopy(schema)
        del wire_schema["properties"]["evidence_ids"]["maxItems"]
        del wire_schema["properties"]["guidance_ids"]["maxItems"]
        del wire_schema["$defs"]["nested"]["maxItems"]
        wire_schema["properties"]["evidence_ids"]["description"] = "Cite available records. Return at most 8 items."
        wire_schema["properties"]["guidance_ids"]["description"] = "Return at most 0 items."
        wire_schema["$defs"]["nested"]["description"] = "Return at most 2 items."
        handoff = {"check": "review_cited_records", "evidence_ids": ["r001"], "guidance_ids": []}
        marker = "private-synthetic-reasoning"
        self.stubber.add_response("converse", completion([
            {"reasoningContent": {"reasoningText": {"text": marker, "signature": "synthetic-signature"}}},
            {"text": json.dumps(handoff)},
        ]))
        model = BedrockModel(client=self.client)

        result = model.chat(MESSAGES, tools=TOOLS, output_schema=schema)

        self.stubber.assert_no_pending_responses()
        self.assertEqual(schema, original)
        self.assertEqual(json.loads(result["content"]), handoff)
        self.assertFalse(result.get("tool_calls"))
        self.assertEqual(result["usage"], TokenUsage(input_tokens=40, output_tokens=10))
        self.assertNotIn(marker, json.dumps(result, default=str))
        request = self.requests[0]
        self.assertNotIn("toolConfig", request)
        self.assertEqual(request["outputConfig"]["textFormat"]["type"], "json_schema")
        native_schema = request["outputConfig"]["textFormat"]["structure"]["jsonSchema"]
        self.assertEqual(native_schema["name"], "handoff")
        self.assertIsInstance(native_schema["schema"], str)
        self.assertEqual(json.loads(native_schema["schema"]), wire_schema)
        self.assertEqual(request["inferenceConfig"], {"maxTokens": 4096})
        self.assertEqual(request["additionalModelRequestFields"], {
            "thinking": {"type": "adaptive"}, "output_config": {"effort": "medium"},
        })

    def test_invalid_model_is_rejected_before_loading_the_provider(self):
        with patch("sentinelai.bedrock_model.ChatBedrockConverse") as provider:
            for model in ("opus-5", "claude-opus-5-5", "OPUS-5.5", "", None):
                with self.subTest(model=model), self.assertRaises(ValueError):
                    BedrockModel(client=self.client, model=model)

        provider.assert_not_called()
        self.assertEqual(self.requests, [])

    def test_selects_a_tool_with_the_fixed_bedrock_inference_profile(self):
        arguments = {"query": "inspection mode"}
        self.stubber.add_response("converse", completion([tool_use("search_guidance", arguments)]))

        result = self.model.chat(MESSAGES, tools=TOOLS)

        self.stubber.assert_no_pending_responses()
        self.assertEqual(self.model.model_name, MODEL_ID)
        self.assertEqual(result["role"], "assistant")
        self.assertIsInstance(result["usage"], TokenUsage)
        self.assertEqual(result["usage"].model_dump(), {"input_tokens": 40, "output_tokens": 10})
        self.assertEqual(len(result["tool_calls"]), 1)
        self.assertEqual(result["tool_calls"][0]["function"], {"name": "search_guidance", "arguments": arguments})
        request = self.requests[0]
        self.assertEqual(request["modelId"], MODEL_ID)
        self.assertEqual(request["system"], [{"text": MESSAGES[0]["content"]}])
        self.assertEqual(request["messages"], [{"role": "user", "content": [{"text": MESSAGES[1]["content"]}]}])
        self.assertEqual(request["toolConfig"]["toolChoice"], {"any": {}})
        tool = request["toolConfig"]["tools"][0]["toolSpec"]
        self.assertEqual(tool["name"], "search_guidance")
        self.assertEqual(tool["inputSchema"]["json"], SEARCH_SCHEMA)
        self.assertEqual(request["inferenceConfig"]["temperature"], 0)
        self.assertEqual(request["inferenceConfig"]["maxTokens"], 512)
        self.assertNotIn("additionalModelRequestFields", request)

    def test_global_scope_reaches_converse_without_changing_the_client_region(self):
        model = BedrockModel(model="haiku-4.5", client=self.client, inference_scope="global")
        arguments = {"query": "inspection mode"}
        self.stubber.add_response(
            "converse", completion([tool_use("search_guidance", arguments)]),
            expected_params={
                "modelId": GLOBAL_MODEL_ID,
                "system": [{"text": MESSAGES[0]["content"]}],
                "messages": [{"role": "user", "content": [{"text": MESSAGES[1]["content"]}]}],
                "toolConfig": ANY,
                "inferenceConfig": ANY,
            },
        )

        result = model.chat(MESSAGES, tools=TOOLS)

        self.stubber.assert_no_pending_responses()
        self.assertEqual(model.model_name, GLOBAL_MODEL_ID)
        self.assertEqual(self.client.meta.region_name, "us-east-1")
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.requests[0]["modelId"], GLOBAL_MODEL_ID)
        self.assertEqual(result["tool_calls"][0]["function"]["arguments"], arguments)

    def test_invalid_inference_scope_is_rejected_before_loading_the_provider(self):
        with patch("sentinelai.bedrock_model.ChatBedrockConverse") as provider:
            for scope in ("eu", "GLOBAL", "", None):
                with self.subTest(scope=scope), self.assertRaises(ValueError):
                    BedrockModel(client=self.client, inference_scope=scope)

        provider.assert_not_called()
        self.assertEqual(self.requests, [])

    def test_submits_exactly_the_handoff_schema_to_bedrock(self):
        handoff = {"evidence_ids": ["r001"]}
        self.stubber.add_response("converse", completion([tool_use("submit_handoff", handoff)]))

        result = self.model.chat(MESSAGES, output_schema=HANDOFF_SCHEMA)

        self.stubber.assert_no_pending_responses()
        self.assertEqual(json.loads(result["content"]), handoff)
        self.assertFalse(result.get("tool_calls"))
        self.assertEqual(result["usage"], TokenUsage(input_tokens=40, output_tokens=10))
        config = self.requests[0]["toolConfig"]
        self.assertEqual(config["toolChoice"], {"tool": {"name": "submit_handoff"}})
        self.assertEqual(len(config["tools"]), 1)
        self.assertEqual(config["tools"][0]["toolSpec"]["inputSchema"]["json"], HANDOFF_SCHEMA)

    def test_rejects_missing_unexpected_and_multiple_handoff_calls(self):
        handoff = {"evidence_ids": ["r001"]}
        for content in (
            [{"text": "A handoff in free text."}],
            [tool_use("search_guidance", handoff)],
            [tool_use("submit_handoff", handoff), tool_use("submit_handoff", handoff, "tooluse_second")],
        ):
            with self.subTest(content=content):
                self.stubber.add_response("converse", completion(content))

                result = self.model.chat(MESSAGES, output_schema=HANDOFF_SCHEMA)

                self.assertNotIn("content", result)
                self.assertFalse(result.get("tool_calls"))
                self.assertEqual(result["usage"], TokenUsage(input_tokens=40, output_tokens=10))
                self.stubber.assert_no_pending_responses()

    def test_truncated_reply_preserves_usage_without_exposing_partial_content(self):
        marker = "private-synthetic-partial-response"
        response = completion([{"text": marker}])
        response["stopReason"] = "max_tokens"
        response["usage"] = {"inputTokens": 40, "outputTokens": 512, "totalTokens": 552}
        self.stubber.add_response("converse", response)

        with self.assertRaises(ModelError) as caught:
            self.model.chat(MESSAGES, output_schema=HANDOFF_SCHEMA)

        self.stubber.assert_no_pending_responses()
        self.assertEqual(caught.exception.reason, "model_token_limit")
        self.assertEqual(caught.exception.usage, TokenUsage(input_tokens=40, output_tokens=512))
        self.assertNotIn(marker, str(caught.exception))

    def test_tool_calls_require_tool_use_stop_reason_before_they_can_be_used(self):
        marker = "private-synthetic-unfinished-tool-call"
        for model_name, handoff in (("opus-5.5", False), ("haiku-4.5", False), ("haiku-4.5", True)):
            model = BedrockModel(model=model_name, client=self.client)
            for reason in ("end_turn", "pause_turn"):
                with self.subTest(model=model_name, handoff=handoff, stop_reason=reason):
                    response = completion([tool_use(
                        "submit_handoff" if handoff else "search_guidance",
                        {"evidence_ids": [marker]} if handoff else {"query": marker},
                    )])
                    response["stopReason"] = reason
                    self.stubber.add_response("converse", response)

                    result = model.chat(MESSAGES, **(
                        {"output_schema": HANDOFF_SCHEMA} if handoff else {"tools": TOOLS}
                    ))

                    self.assertNotIn("content", result)
                    self.assertFalse(result.get("tool_calls"))
                    self.assertEqual(result["usage"], TokenUsage(input_tokens=40, output_tokens=10))
                    self.assertNotIn(marker, json.dumps(result, default=str))
                    self.stubber.assert_no_pending_responses()

    def test_rejected_stop_reasons_never_expose_partial_tools_or_handoffs(self):
        marker = "private-synthetic-rejected-response"
        for model_name in ("opus-5.5", "haiku-4.5"):
            model = BedrockModel(model=model_name, client=self.client)
            for path in ("tools", "handoff"):
                for reason in (
                    "content_filtered", "guardrail_intervened", "malformed_model_output",
                    "malformed_tool_use", "model_context_window_exceeded", "refusal", "max_tokens",
                ):
                    with self.subTest(model=model_name, path=path, stop_reason=reason):
                        handoff = {"evidence_ids": [marker]}
                        content = (
                            [tool_use("search_guidance", {"query": marker})] if path == "tools"
                            else [{"text": json.dumps(handoff)}] if model_name == "opus-5.5"
                            else [tool_use("submit_handoff", handoff)]
                        )
                        response = completion(content)
                        response["stopReason"] = reason
                        self.stubber.add_response("converse", response)

                        with self.assertRaises(ModelError) as caught:
                            model.chat(MESSAGES, **({"tools": TOOLS} if path == "tools" else {
                                "output_schema": HANDOFF_SCHEMA,
                            }))

                        self.assertEqual(caught.exception.reason, (
                            "model_token_limit" if reason == "max_tokens" else "model_response_rejected"
                        ))
                        self.assertEqual(caught.exception.usage, TokenUsage(input_tokens=40, output_tokens=10))
                        self.assertNotIn(marker, str(caught.exception))
                        self.stubber.assert_no_pending_responses()

    def test_incomplete_provider_response_has_unknown_usage(self):
        response = completion([tool_use("search_guidance", {"query": "inspection mode"})])
        del response["usage"]

        with patch.object(self.client, "converse", return_value=response), self.assertRaises(ModelError) as caught:
            self.model.chat(MESSAGES, tools=TOOLS)

        self.assertEqual(caught.exception.reason, "model_invalid_response")
        self.assertIsNone(caught.exception.usage)

    def test_provider_error_keeps_remote_details_out_of_the_message(self):
        marker = "private-synthetic-bedrock-error"
        self.stubber.add_client_error(
            "converse", service_error_code="AccessDeniedException", service_message=marker, http_status_code=403,
        )

        with self.assertRaises(ModelError) as caught:
            self.model.chat(MESSAGES, tools=TOOLS)

        self.stubber.assert_no_pending_responses()
        self.assertEqual(caught.exception.reason, "bedrock_access_denied")
        self.assertIsNone(caught.exception.usage)
        self.assertNotIn(marker, str(caught.exception))
