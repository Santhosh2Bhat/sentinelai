import json
from collections.abc import Mapping
from typing import Annotated, Any, Literal

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, PartialCredentialsError
from langchain_aws import ChatBedrockConverse
from pydantic import BaseModel, ConfigDict, Field, ValidationError


_MODEL_IDS = {
    "opus-5.5": "anthropic.claude-opus-5-5",
    "haiku-4.5": "anthropic.claude-haiku-4-5-20251001-v1:0",
}
MODEL_ID = f"us.{_MODEL_IDS['opus-5.5']}"
AWS_REGION = "us-east-1"
_HANDOFF_TOOL = "submit_handoff"
_MAX_REQUEST_BYTES = 128 * 1024
_REJECTED_STOP_REASONS = {
    "content_filtered", "guardrail_intervened", "malformed_model_output",
    "malformed_tool_use", "model_context_window_exceeded", "refusal",
}
_AWS_FAILURE_REASONS = {
    "AccessDeniedException": "bedrock_access_denied",
    "ExpiredTokenException": "aws_credentials_expired",
    "InvalidClientTokenId": "aws_credentials_rejected",
    "ResourceNotFoundException": "bedrock_model_not_found",
    "ThrottlingException": "bedrock_throttled",
    "UnrecognizedClientException": "aws_credentials_rejected",
    "ValidationException": "bedrock_request_rejected",
}
_AWS_CONFIG = Config(
    connect_timeout=3,
    read_timeout=45,
    retries={"mode": "standard", "total_max_attempts": 1},
    ignore_configured_endpoint_urls=True,
)


class TokenUsage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    input_tokens: Annotated[int, Field(strict=True, ge=0)]
    output_tokens: Annotated[int, Field(strict=True, ge=0)]


def _read_token_usage(metadata: Mapping[str, Any] | None) -> TokenUsage | None:
    if not isinstance(metadata, Mapping):
        return None
    try:
        return TokenUsage(
            input_tokens=metadata.get("input_tokens"), output_tokens=metadata.get("output_tokens"),
        )
    except ValidationError:
        return None


def _native_schema(value: Any) -> Any:
    """Copy the schema into Bedrock's subset; Python still enforces every bound."""
    if isinstance(value, list):
        return [_native_schema(item) for item in value]
    if not isinstance(value, dict):
        return value
    result = {key: _native_schema(item) for key, item in value.items() if key != "maxItems"}
    if "maxItems" in value:
        description = result.get("description", "")
        result["description"] = f"{description} Return at most {value['maxItems']} items.".strip()
    return result


class ModelError(Exception):
    """The model provider could not return a usable response."""

    def __init__(
        self, message: str, *, reason: str = "model_unavailable", usage: TokenUsage | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.usage = usage


class BedrockModel:
    model_name = MODEL_ID

    def __init__(
        self, *, client: Any = None,
        model: Literal["opus-5.5", "haiku-4.5"] = "opus-5.5",
        inference_scope: Literal["us", "global"] = "us",
    ) -> None:
        if model not in _MODEL_IDS:
            raise ValueError("Choose opus-5.5 or haiku-4.5 as the Bedrock model.")
        if inference_scope not in ("us", "global"):
            raise ValueError("Choose us or global as the Bedrock inference scope.")
        self.model_name = f"{inference_scope}.{_MODEL_IDS[model]}"
        self._native_output = model == "opus-5.5"
        self._client = client
        self._model: ChatBedrockConverse | None = None

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        output_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if output_schema is not None and not self._native_output:
            tools = [{"type": "function", "function": {
                "name": _HANDOFF_TOOL,
                "description": "Submit the analyst's selected next check and its citations.",
                "parameters": output_schema,
            }}]
        if not tools and output_schema is None:
            raise ModelError("Bedrock requires a tool schema for this workflow.")
        request_bytes = len(json.dumps({
            "messages": messages, "tools": tools, "output_schema": output_schema,
        }).encode("utf-8"))
        if request_bytes > _MAX_REQUEST_BYTES:
            raise ModelError("The Bedrock request exceeds its size limit.")

        try:
            if self._model is None:
                options = {
                    "max_tokens": 4096,
                    "additional_model_request_fields": {
                        "thinking": {"type": "adaptive"},
                        "output_config": {"effort": "medium"},
                    },
                    "supports_tool_choice_values": ("auto",),
                    "config": _AWS_CONFIG.merge(Config(read_timeout=120)),
                } if self._native_output else {
                    "max_tokens": 512, "temperature": 0, "config": _AWS_CONFIG,
                }
                self._model = ChatBedrockConverse(
                    model=self.model_name,
                    region_name=AWS_REGION,
                    disable_streaming=True,
                    cache=False,
                    client=self._client,
                    bedrock_client=self._client,
                    **options,
                )
            if output_schema is not None and self._native_output:
                response = self._model.bind(output_config={"textFormat": {
                    "type": "json_schema", "structure": {"jsonSchema": {
                        "name": "handoff", "schema": json.dumps(_native_schema(output_schema)),
                    }},
                }}).invoke(messages)
            else:
                tool_choice = "auto" if self._native_output else (
                    _HANDOFF_TOOL if output_schema is not None else "any"
                )
                response = self._model.bind_tools(tools, tool_choice=tool_choice).invoke(messages)
        except ClientError as error:
            code = error.response["Error"]["Code"]
            reason = _AWS_FAILURE_REASONS.get(code, "model_unavailable")
            raise ModelError("Bedrock could not complete the model request.", reason=reason) from None
        except (NoCredentialsError, PartialCredentialsError):
            raise ModelError("AWS credentials are unavailable.", reason="aws_credentials_unavailable") from None
        except KeyError:
            raise ModelError("Bedrock returned an incomplete response.", reason="model_invalid_response") from None
        except (BotoCoreError, ValueError):
            raise ModelError("Bedrock could not complete the model request.") from None

        usage = _read_token_usage(response.usage_metadata)
        stop_reason = response.response_metadata.get("stopReason")
        if stop_reason == "max_tokens":
            raise ModelError(
                "The Bedrock response reached its token limit.", reason="model_token_limit", usage=usage,
            )
        if stop_reason in _REJECTED_STOP_REASONS:
            raise ModelError(
                "Bedrock did not return an accepted completion.", reason="model_response_rejected", usage=usage,
            )
        reply: dict[str, Any] = {"role": "assistant"}
        if usage is not None:
            reply["usage"] = usage
        calls = response.tool_calls
        if response.invalid_tool_calls:
            return reply
        if output_schema is not None:
            if self._native_output and not calls and stop_reason == "end_turn":
                reply["content"] = response.text
            elif (not self._native_output and stop_reason == "tool_use"
                  and len(calls) == 1 and calls[0]["name"] == _HANDOFF_TOOL):
                reply["content"] = json.dumps(calls[0]["args"])
        else:
            reply["tool_calls"] = [
                {"function": {"name": call["name"], "arguments": call["args"]}}
                for call in calls if stop_reason == "tool_use"
            ]
        return reply
