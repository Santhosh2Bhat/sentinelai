import json
import re

from sentinelai.records import InputError, parse_wire_timestamp


_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_HEADER = re.compile(
    rf"[ \t]*(?:<(?P<priority>[0-9]{{1,3}})>[ \t]*)?"
    rf"(?P<timestamp>{_TIMESTAMP.pattern})(?P<metadata>[ \t].*)"
)
_EVENT = re.compile(r"[0-7]-(?P<message_id>43000[123]):[ \t]*(?P<fields>.*)")
_FIELD = re.compile(r"[ \t]*(?P<name>[A-Za-z][A-Za-z0-9_. -]*):[ \t]*")
_DECIMAL = re.compile(r"[0-9]+")
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_JSON = json.JSONDecoder()

_EVENT_TYPES = {"430001": "intrusion", "430002": "connection_start", "430003": "connection_end"}
_COMMON_FIELDS = {
    "DeviceUUID": "device_uuid",
    "FirstPacketSecond": "first_packet_time",
    "SrcIP": "source_ip",
    "DstIP": "destination_ip",
    "Protocol": "protocol",
}
_INTRUSION_FIELDS = {"Message": "signature", "InlineResult": "inline_result"}
_CONNECTION_FIELDS = {"AccessControlRuleAction": "action", "AccessControlRuleReason": "reason"}
_IDENTIFIERS = {"InstanceID": "connection_instance_id", "ConnectionID": "connection_counter", "SID": "sid"}
_PORTS = {"SrcPort": "source_port", "DstPort": "destination_port"}
_ICMP_PROTOCOLS = {"icmp", "icmp6", "icmpv6", "1", "58"}


def _field_values(text: str) -> dict[str, str]:
    result = {}
    position = 0
    while True:
        field = _FIELD.match(text, position)
        if field is None:
            raise InputError("Use a comma-separated FTD field list with name and value pairs")
        name = field["name"].rstrip(" ")
        if name in result:
            raise InputError("Duplicate FTD field")
        position = field.end()
        if text.startswith('"', position):
            try:
                value, position = _JSON.raw_decode(text, position)
                value.encode("utf-8")
            except ValueError:
                raise InputError("Use a valid double-quoted FTD field value") from None
            while position < len(text) and text[position] in " \t":
                position += 1
        else:
            comma = text.find(",", position)
            end = len(text) if comma == -1 else comma
            value = text[position:end].rstrip(" \t")
            position = end
            if '"' in value or value.startswith("'"):
                raise InputError("Use double quotes around the entire quoted FTD field value")

        if not value.strip() or _CONTROL.search(value):
            raise InputError("Use a nonempty FTD field value without control characters")
        result[name] = value
        if position == len(text):
            return result
        if text[position] != ",":
            raise InputError("Use a comma between FTD fields")
        position += 1


def _unsigned(value: str, name: str, maximum: int) -> int:
    if len(value) <= len(str(maximum)) and _DECIMAL.fullmatch(value):
        number = int(value)
        if number <= maximum:
            return number
    raise InputError(f"Use an unsigned decimal {name} within the supported range")


def _require_timestamp(value: str, name: str) -> None:
    if _TIMESTAMP.fullmatch(value):
        try:
            parse_wire_timestamp(value)
        except ValueError:
            pass
        else:
            return
    raise InputError(f"Use an ISO 8601 {name} with an explicit timezone offset")


def _decode_line(line: str) -> dict[str, str | int]:
    header, marker, event = line.partition("%FTD-")
    prefix = _HEADER.fullmatch(header)
    message = _EVENT.fullmatch(event)
    if (not marker or prefix is None or message is None or "%FTD" in header
            or not header.endswith((" ", "\t"))):
        raise InputError("Use an ISO 8601 timestamp and an FTD message ID of 430001, 430002, or 430003")
    if _CONTROL.search(line):
        raise InputError("The FTD syslog line contains a control character")
    if prefix["priority"] is not None:
        _unsigned(prefix["priority"], "syslog priority", 191)
    if any(_TIMESTAMP.fullmatch(token) for token in prefix["metadata"].split()):
        raise InputError("Use an FTD header with one sender timestamp")
    timestamp = prefix["timestamp"]
    _require_timestamp(timestamp, "header timestamp")

    fields = _field_values(message["fields"])
    event_type = _EVENT_TYPES[message["message_id"]]
    mapping = _INTRUSION_FIELDS if event_type == "intrusion" else _CONNECTION_FIELDS
    row: dict[str, str | int] = {"timestamp": timestamp, "event_type": event_type}
    for name, key in (_COMMON_FIELDS | mapping).items():
        if name in fields:
            row[key] = fields[name]
    if "FirstPacketSecond" in fields:
        _require_timestamp(fields["FirstPacketSecond"], "FirstPacketSecond")
    for name, key in _IDENTIFIERS.items():
        if name in fields and (name != "SID" or event_type == "intrusion"):
            row[key] = _unsigned(fields[name], name, (1 << 64) - 1)
    if fields.get("Protocol", "").casefold() not in _ICMP_PROTOCOLS:
        for name, key in _PORTS.items():
            if name in fields:
                row[key] = _unsigned(fields[name], name, 65535)
    return row


def decode_ftd_syslog(text: str) -> list[tuple[str, dict[str, str | int]]]:
    """Decode single-line FTD security events for the normalized record validator."""
    rows = []
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.removesuffix("\r")
        if not line.strip(" \t"):
            continue
        location = f"line {number}"
        try:
            rows.append((location, _decode_line(line)))
        except InputError as error:
            raise InputError(f"{location}: {error}") from None
    return rows
