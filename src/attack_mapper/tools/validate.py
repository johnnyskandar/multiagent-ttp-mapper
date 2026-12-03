"""Verify technique IDs against the offline ATT&CK index."""

from langchain_core.tools import tool

from attack_mapper.state import RejectionReason
from attack_mapper.tools.attack_index import lookup_technique_id


def validate_technique_id(technique_id: str) -> dict:
    """Check an ATT&CK technique ID and return status and a short description."""
    record = lookup_technique_id(technique_id)
    if "error" in record:
        result = {"error": record["error"]}
        if record.get("exists") is False:
            result["reason"] = RejectionReason.UNKNOWN_ID.value
        return result
    if not record["exists"]:
        return {"valid": False, "reason": RejectionReason.UNKNOWN_ID.value}

    result = {
        "valid": not (record["deprecated"] or record["revoked"]),
        "id": record["id"],
        "name": record["name"],
        "tactics": record["tactics"],
        "description": record["description"],
        "deprecated": record["deprecated"],
        "revoked": record["revoked"],
    }
    if not result["valid"]:
        result["reason"] = RejectionReason.DEPRECATED_ID.value
        if record["revoked_by"]:
            result["revoked_by"] = record["revoked_by"]
    return result


validate_technique_id_tool = tool("validate_technique_id")(validate_technique_id)
validate_technique_id_tool.handle_validation_error = lambda _: validate_technique_id(None)
