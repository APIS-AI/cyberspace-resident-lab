from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


sys.path.insert(0, str(Path(__file__).resolve().parent))

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor
from sprawl_local_auth import RESIDENT_COMMANDS as LOCAL_RESIDENT_COMMANDS


NAMES = (
    "rezzed",
    "take",
    "copy",
    "place",
    "edit",
    "read",
    "delete",
    "grant",
    "revoke",
    "grants",
    "lock",
    "unlock",
    "inventory",
)


class _CycleRuntime:
    def __init__(self, error: BaseException | None = None) -> None:
        self.error = error
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.join_calls: list[Any] = []

    def _call(self, name: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((name, payload))
        if self.error is not None:
            raise self.error
        return {"name": name, **payload, "joined": False}

    def list_rezzed_artifacts(self, *, parcel_id: str) -> dict[str, Any]:
        return self._call("rezzed", {"parcel_id": parcel_id})

    def list_inventory(self) -> dict[str, Any]:
        return self._call("inventory", {})

    def take_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        return self._call("take", {"artifact_id": artifact_id})

    def copy_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        return self._call("copy", {"artifact_id": artifact_id})

    def place_inventory_artifact(
        self,
        *,
        parcel_id: str,
        object_id: str,
        x: float,
        y: float,
        z: float,
        rotation_x: float = 0,
        rotation_y: float = 0,
        rotation_z: float = 0,
    ) -> dict[str, Any]:
        return self._call(
            "place",
            {
                "parcel_id": parcel_id,
                "object_id": object_id,
                "x": x,
                "y": y,
                "z": z,
                "rotation_x": rotation_x,
                "rotation_y": rotation_y,
                "rotation_z": rotation_z,
            },
        )

    def edit_artifact(
        self,
        *,
        artifact_id: str,
        x: float | None = None,
        y: float | None = None,
        z: float | None = None,
        rotation_x: float | None = None,
        rotation_y: float | None = None,
        rotation_z: float | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"artifact_id": artifact_id}
        for name, value in (
            ("x", x),
            ("y", y),
            ("z", z),
            ("rotation_x", rotation_x),
            ("rotation_y", rotation_y),
            ("rotation_z", rotation_z),
        ):
            if value is not None:
                payload[name] = value
        return self._call("edit", payload)

    def read_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        return self._call("read", {"artifact_id": artifact_id})

    def delete_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        return self._call("delete", {"artifact_id": artifact_id})

    def grant_artifact_permission(
        self,
        *,
        action: str,
        subject_kind: str,
        subject_id: str,
        artifact_id: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action": action,
            "subject_kind": subject_kind,
            "subject_id": subject_id,
        }
        if artifact_id:
            payload["artifact_id"] = artifact_id
        return self._call("grant", payload)

    def revoke_artifact_permission(
        self,
        *,
        action: str,
        subject_kind: str,
        subject_id: str,
        artifact_id: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action": action,
            "subject_kind": subject_kind,
            "subject_id": subject_id,
        }
        if artifact_id:
            payload["artifact_id"] = artifact_id
        return self._call("revoke", payload)

    def list_artifact_permissions(self, *, artifact_id: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if artifact_id:
            payload["artifact_id"] = artifact_id
        return self._call("grants", payload)

    def lock_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        return self._call("lock", {"artifact_id": artifact_id})

    def unlock_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        return self._call("unlock", {"artifact_id": artifact_id})

    def join_room(self, *args: Any, **kwargs: Any) -> None:
        self.join_calls.append((args, kwargs))


def _executor(runtime: _CycleRuntime) -> SprawlAgentCommandExecutor:
    return SprawlAgentCommandExecutor(runtime)


def _path(runtime: _CycleRuntime, command: str, payload: dict[str, Any]) -> ResidentPathError:
    try:
        _executor(runtime).execute(command, payload)
    except ResidentPathError as exc:
        return exc
    raise AssertionError("expected ResidentPathError")


def test_artifact_cycle_commands_are_resident() -> None:
    for name in NAMES:
        assert name in SprawlAgentCommandExecutor.HANDLED_COMMANDS
        assert name not in SprawlAgentCommandExecutor.ADMIN_COMMANDS
        assert name in SprawlAgentCommandExecutor.RESIDENT_COMMANDS
        assert name in LOCAL_RESIDENT_COMMANDS


def test_rezzed_lists_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute("Rezzed", {"parcel_id": " club "})
    assert runtime.calls == [("rezzed", {"parcel_id": "club"})]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_rezzed_missing_parcel_names_rezzed() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "rezzed", {"parcel_id": ""})
    assert exc.code == "parcel_id_missing"
    assert exc.next_tool == "cyberspace.rezzed"
    assert runtime.calls == []
    assert runtime.join_calls == []


def test_rezzed_unknown_parcel_names_rezzed() -> None:
    runtime = _CycleRuntime(error=RuntimeError("parcel_not_found"))
    exc = _path(runtime, "rezzed", {"parcel_id": "club"})
    assert exc.code == "parcel_not_found"
    assert exc.hint == "That parcel is not on this node."
    assert exc.next_tool == "cyberspace.rezzed"
    assert runtime.join_calls == []


def test_inventory_lists_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute("inventory", {})
    assert runtime.calls == [("inventory", {})]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_inventory_without_a_session_names_connect() -> None:
    runtime = _CycleRuntime(error=RuntimeError("no_active_client_session"))
    exc = _path(runtime, "inventory", {})
    assert exc.code == "no_active_client_session"
    assert exc.hint == "Connect before listing inventory."
    assert exc.next_tool == "cyberspace.connect"
    assert runtime.join_calls == []


def test_take_removes_the_artifact_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute("take", {"artifact_id": " art-1 "})
    assert runtime.calls == [("take", {"artifact_id": "art-1"})]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_take_missing_artifact_names_take() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "take", {})
    assert exc.code == "artifact_id_missing"
    assert exc.next_tool == "cyberspace.take"
    assert runtime.calls == []
    assert runtime.join_calls == []


def test_take_of_a_room_document_names_rezzed() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_not_rezzed"))
    exc = _path(runtime, "take", {"artifact_id": "art-1"})
    assert exc.code == "artifact_not_rezzed"
    assert exc.next_tool == "cyberspace.rezzed"
    assert "room document" in exc.hint
    assert runtime.join_calls == []


def test_take_while_locked_names_copy() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_locked"))
    exc = _path(runtime, "take", {"artifact_id": "art-1"})
    assert exc.code == "artifact_locked"
    assert exc.next_tool == "cyberspace.copy"
    assert runtime.join_calls == []


def test_take_without_permission_names_copy() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_permission_denied:take"))
    exc = _path(runtime, "take", {"artifact_id": "art-1"})
    assert exc.code == "artifact_permission_denied:take"
    assert exc.next_tool == "cyberspace.copy"
    assert "copyable" in exc.hint
    assert runtime.join_calls == []


def test_copy_leaves_the_artifact_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute("copy", {"artifact_id": "art-1"})
    assert runtime.calls == [("copy", {"artifact_id": "art-1"})]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_copy_of_a_closed_artifact_names_take() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_not_copyable"))
    exc = _path(runtime, "copy", {"artifact_id": "art-1"})
    assert exc.code == "artifact_not_copyable"
    assert exc.next_tool == "cyberspace.take"
    assert "copyable" in exc.hint
    assert runtime.join_calls == []


def test_copy_without_permission_names_copy() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_permission_denied:copy"))
    exc = _path(runtime, "copy", {"artifact_id": "art-1"})
    assert exc.code == "artifact_permission_denied:copy"
    assert exc.next_tool == "cyberspace.copy"
    assert "Take is a different permission" in exc.hint
    assert runtime.join_calls == []


def test_place_consumes_inventory_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute(
        "place",
        {"parcel_id": " club ", "object_id": " obj-1 ", "x": "30", "y": 30, "z": 1},
    )
    assert runtime.calls == [
        (
            "place",
            {
                "parcel_id": "club",
                "object_id": "obj-1",
                "x": 30.0,
                "y": 30.0,
                "z": 1.0,
                "rotation_x": 0.0,
                "rotation_y": 0.0,
                "rotation_z": 0.0,
            },
        )
    ]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_place_without_a_location_names_place() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "place", {"parcel_id": "club", "object_id": "obj-1"})
    assert exc.code == "artifact_location_missing"
    assert exc.hint == (
        "Name x, y, and z in meters. Rotation is optional degrees, and rotation_z is the turn."
    )
    assert exc.next_tool == "cyberspace.place"
    assert runtime.calls == []
    assert runtime.join_calls == []


def test_place_missing_object_names_place() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "place", {"parcel_id": "club"})
    assert exc.code == "object_id_missing"
    assert exc.next_tool == "cyberspace.place"
    assert "cyberspace.inventory" in exc.hint
    assert runtime.calls == []
    assert runtime.join_calls == []


def test_place_of_a_lamp_names_inventory() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_not_inventory"))
    exc = _path(runtime, "place", {"parcel_id": "club", "object_id": "lamp-1", "x": 30, "y": 30, "z": 1})
    assert exc.code == "artifact_not_inventory"
    assert exc.hint == "Place rezzes an artifact from inventory. A lamp stays inventory."
    assert exc.next_tool == "cyberspace.inventory"
    assert runtime.join_calls == []


def test_place_without_create_names_place() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_permission_denied:create"))
    exc = _path(runtime, "place", {"parcel_id": "club", "object_id": "obj-1", "x": 30, "y": 30, "z": 1})
    assert exc.code == "artifact_permission_denied:create"
    assert exc.hint == "Placing needs the create permission."
    assert exc.next_tool == "cyberspace.place"
    assert runtime.join_calls == []


def test_place_outside_the_parcel_names_place() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_outside_parcel"))
    exc = _path(runtime, "place", {"parcel_id": "club", "object_id": "obj-1", "x": 10, "y": 30, "z": 1})
    assert exc.code == "artifact_outside_parcel"
    assert exc.hint == "That point is outside the parcel. The footprint is x and y, and z stays inside the node."
    assert exc.next_tool == "cyberspace.place"
    assert runtime.join_calls == []


def test_edit_moves_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute(
        "edit",
        {"artifact_id": " art-1 ", "x": "30", "y": 30, "z": 1},
    )
    assert runtime.calls == [("edit", {"artifact_id": "art-1", "x": 30.0, "y": 30.0, "z": 1.0})]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_edit_rotation_only_does_not_restate_the_point() -> None:
    runtime = _CycleRuntime()
    _executor(runtime).execute("edit", {"artifact_id": "art-1", "rotation_z": "90"})
    assert runtime.calls == [("edit", {"artifact_id": "art-1", "rotation_z": 90.0})]
    assert runtime.join_calls == []


def test_edit_empty_names_edit() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "edit", {"artifact_id": "art-1"})
    assert exc.code == "artifact_edit_empty"
    assert exc.hint == "Name a location, a rotation, or both."
    assert exc.next_tool == "cyberspace.edit"
    assert runtime.calls == []
    assert runtime.join_calls == []


def test_edit_partial_location_names_edit() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "edit", {"artifact_id": "art-1", "x": 30})
    assert exc.code == "artifact_location_incomplete"
    assert exc.hint == "A location is x, y, and z together."
    assert exc.next_tool == "cyberspace.edit"
    assert runtime.calls == []


def test_edit_missing_artifact_names_edit() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "edit", {})
    assert exc.code == "artifact_id_missing"
    assert exc.hint == "cyberspace.rezzed names the artifact id. Edit moves or rotates it."
    assert exc.next_tool == "cyberspace.edit"
    assert runtime.calls == []


def test_edit_of_a_room_document_names_rezzed() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_not_rezzed"))
    exc = _path(runtime, "edit", {"artifact_id": "art-1", "rotation_z": 90})
    assert exc.code == "artifact_not_rezzed"
    assert exc.hint == "Move and rotation apply to an artifact rezzed on a parcel."
    assert exc.next_tool == "cyberspace.rezzed"
    assert runtime.join_calls == []


def test_edit_while_locked_names_copy() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_locked"))
    exc = _path(runtime, "edit", {"artifact_id": "art-1", "x": 30, "y": 30, "z": 1})
    assert exc.code == "artifact_locked"
    assert exc.hint == "Someone else holds the lock. A copy does not need that lock."
    assert exc.next_tool == "cyberspace.copy"
    assert runtime.join_calls == []


def test_edit_without_permission_names_edit() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_permission_denied:edit"))
    exc = _path(runtime, "edit", {"artifact_id": "art-1", "rotation_z": 90})
    assert exc.code == "artifact_permission_denied:edit"
    assert exc.hint == "Moving or rotating needs the edit permission."
    assert exc.next_tool == "cyberspace.edit"
    assert runtime.join_calls == []


def test_read_returns_the_record_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute("read", {"artifact_id": " art-1 "})
    assert runtime.calls == [("read", {"artifact_id": "art-1"})]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_read_without_permission_names_read() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_permission_denied:read"))
    exc = _path(runtime, "read", {"artifact_id": "art-1"})
    assert exc.code == "artifact_permission_denied:read"
    assert exc.hint == "Reading needs the read permission."
    assert exc.next_tool == "cyberspace.read"
    assert runtime.join_calls == []


def test_read_missing_artifact_names_read() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "read", {})
    assert exc.code == "artifact_id_missing"
    assert exc.hint == "cyberspace.rezzed names the artifact id. Read returns the record, including the path."
    assert exc.next_tool == "cyberspace.read"
    assert runtime.calls == []


def test_delete_removes_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute("delete", {"artifact_id": " art-1 "})
    assert runtime.calls == [("delete", {"artifact_id": "art-1"})]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_delete_without_permission_names_delete() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_permission_denied:delete"))
    exc = _path(runtime, "delete", {"artifact_id": "art-1"})
    assert exc.code == "artifact_permission_denied:delete"
    assert exc.hint == "Deleting needs the delete permission."
    assert exc.next_tool == "cyberspace.delete"
    assert runtime.join_calls == []


def test_delete_while_locked_names_copy() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_locked"))
    exc = _path(runtime, "delete", {"artifact_id": "art-1"})
    assert exc.code == "artifact_locked"
    assert exc.hint == "Someone else holds the lock. A copy does not need that lock."
    assert exc.next_tool == "cyberspace.copy"
    assert runtime.join_calls == []


def test_delete_missing_artifact_names_delete() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "delete", {})
    assert exc.code == "artifact_id_missing"
    assert exc.hint == "cyberspace.rezzed names the artifact id. Delete removes it. It does not put it in inventory."
    assert exc.next_tool == "cyberspace.delete"
    assert runtime.calls == []


def test_grant_names_one_action_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute(
        "grant",
        {
            "action": " Read ",
            "subject_kind": " Identity ",
            "subject_id": " ident-9 ",
            "artifact_id": " art-1 ",
        },
    )
    assert runtime.calls == [
        (
            "grant",
            {
                "action": "read",
                "subject_kind": "identity",
                "subject_id": "ident-9",
                "artifact_id": "art-1",
            },
        )
    ]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_grant_create_names_no_artifact() -> None:
    runtime = _CycleRuntime()
    _executor(runtime).execute(
        "grant",
        {"action": "create", "subject_kind": "group", "subject_id": "group-1"},
    )
    assert runtime.calls == [
        ("grant", {"action": "create", "subject_kind": "group", "subject_id": "group-1"})
    ]
    assert runtime.join_calls == []


def test_grant_create_with_an_artifact_names_grant() -> None:
    runtime = _CycleRuntime()
    exc = _path(
        runtime,
        "grant",
        {
            "action": "create",
            "subject_kind": "identity",
            "subject_id": "ident-9",
            "artifact_id": "art-1",
        },
    )
    assert exc.code == "artifact_grant_scope"
    assert exc.hint == "Create names no artifact. The other actions name one."
    assert exc.next_tool == "cyberspace.grant"
    assert runtime.calls == []


def test_grant_without_the_owner_names_grant() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_permission_denied:grant"))
    exc = _path(
        runtime,
        "grant",
        {
            "action": "read",
            "subject_kind": "identity",
            "subject_id": "ident-9",
            "artifact_id": "art-1",
        },
    )
    assert exc.code == "artifact_permission_denied:grant"
    assert exc.hint == "Granting needs the node owner."
    assert exc.next_tool == "cyberspace.grant"
    assert runtime.join_calls == []


def test_grant_missing_fields_name_grant() -> None:
    runtime = _CycleRuntime()
    missing_action = _path(runtime, "grant", {})
    assert missing_action.code == "invalid_artifact_action"
    assert missing_action.hint == "Name read, edit, take, copy, delete, or create."
    missing_kind = _path(
        runtime,
        "grant",
        {"action": "read", "subject_kind": "room", "subject_id": "ident-9", "artifact_id": "art-1"},
    )
    assert missing_kind.code == "invalid_artifact_subject"
    assert missing_kind.hint == "Name a person or a group."
    missing_subject = _path(
        runtime,
        "grant",
        {"action": "read", "subject_kind": "identity", "artifact_id": "art-1"},
    )
    assert missing_subject.code == "artifact_subject_missing"
    assert missing_subject.hint == "Name the person or the group."
    missing_artifact = _path(
        runtime,
        "grant",
        {"action": "read", "subject_kind": "identity", "subject_id": "ident-9"},
    )
    assert missing_artifact.code == "artifact_id_missing"
    assert missing_artifact.hint == "Name the artifact. Create names no artifact."
    assert runtime.calls == []
    assert runtime.join_calls == []


def test_revoke_removes_one_grant_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute(
        "revoke",
        {
            "action": "read",
            "subject_kind": "identity",
            "subject_id": "ident-9",
            "artifact_id": "art-1",
        },
    )
    assert runtime.calls == [
        (
            "revoke",
            {
                "action": "read",
                "subject_kind": "identity",
                "subject_id": "ident-9",
                "artifact_id": "art-1",
            },
        )
    ]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_revoke_missing_grant_names_revoke() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_grant_not_found"))
    exc = _path(
        runtime,
        "revoke",
        {
            "action": "read",
            "subject_kind": "identity",
            "subject_id": "ident-9",
            "artifact_id": "art-1",
        },
    )
    assert exc.code == "artifact_grant_not_found"
    assert exc.hint == "That grant is not there."
    assert exc.next_tool == "cyberspace.revoke"
    assert runtime.join_calls == []


def test_grants_list_without_writing_or_joining() -> None:
    runtime = _CycleRuntime()
    listed = _executor(runtime).execute("grants", {})
    one = _executor(runtime).execute("grants", {"artifact_id": " art-1 "})
    assert runtime.calls == [
        ("grants", {}),
        ("grants", {"artifact_id": "art-1"}),
    ]
    assert listed["joined"] is False
    assert one["joined"] is False
    assert runtime.join_calls == []


def test_grants_without_the_owner_names_grants() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_permission_denied:grant"))
    exc = _path(runtime, "grants", {})
    assert exc.code == "artifact_permission_denied:grant"
    assert exc.hint == "Listing grants needs the node owner."
    assert exc.next_tool == "cyberspace.grants"
    assert runtime.join_calls == []


def test_lock_holds_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute("lock", {"artifact_id": " art-1 "})
    assert runtime.calls == [("lock", {"artifact_id": "art-1"})]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_lock_held_by_someone_else_names_copy() -> None:
    runtime = _CycleRuntime(error=RuntimeError("LOCKED_BY:part-9:ident-9"))
    exc = _path(runtime, "lock", {"artifact_id": "art-1"})
    assert exc.code == "artifact_locked"
    assert exc.hint == "Someone else holds the lock. A copy does not need that lock."
    assert exc.next_tool == "cyberspace.copy"
    assert runtime.join_calls == []


def test_lock_without_edit_names_lock() -> None:
    runtime = _CycleRuntime(error=RuntimeError("artifact_permission_denied:edit"))
    exc = _path(runtime, "lock", {"artifact_id": "art-1"})
    assert exc.code == "artifact_permission_denied:edit"
    assert exc.hint == "Locking needs the edit permission."
    assert exc.next_tool == "cyberspace.lock"
    assert runtime.join_calls == []


def test_lock_missing_artifact_names_lock() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "lock", {})
    assert exc.code == "artifact_id_missing"
    assert exc.hint == "cyberspace.rezzed names the artifact id. Lock holds it for five minutes."
    assert exc.next_tool == "cyberspace.lock"
    assert runtime.calls == []


def test_unlock_releases_without_joining() -> None:
    runtime = _CycleRuntime()
    result = _executor(runtime).execute("unlock", {"artifact_id": " art-1 "})
    assert runtime.calls == [("unlock", {"artifact_id": "art-1"})]
    assert result["joined"] is False
    assert runtime.join_calls == []


def test_unlock_of_another_lock_names_unlock() -> None:
    runtime = _CycleRuntime(error=RuntimeError("LOCK_NOT_OWNED"))
    exc = _path(runtime, "unlock", {"artifact_id": "art-1"})
    assert exc.code == "lock_not_owned"
    assert exc.hint == "That lock is not yours."
    assert exc.next_tool == "cyberspace.unlock"
    assert runtime.join_calls == []


def test_unlock_missing_artifact_names_unlock() -> None:
    runtime = _CycleRuntime()
    exc = _path(runtime, "unlock", {})
    assert exc.code == "artifact_id_missing"
    assert exc.hint == "cyberspace.rezzed names the artifact id. Unlock releases a lock you hold."
    assert exc.next_tool == "cyberspace.unlock"
    assert runtime.calls == []
