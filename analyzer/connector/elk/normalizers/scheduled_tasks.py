"""Normalize scheduled tasks and their execution metadata."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel

from analyzer.core.time import parse_vol3_time
from analyzer.connector.elk.normalizers.base import Normalizer
from analyzer.connector.elk.normalizers.registry import REGISTRY


def _compose_command_line(action: Optional[str], args: Optional[str]) -> Optional[str]:
    """Join the action and arguments into a command line."""
    if not action:
        return None
    if args:
        return f"{action} {args}"
    return action


class ScheduledTaskEntry(BaseModel):
    task_name:                Optional[str]      = None
    display_name:             Optional[str]      = None
    key_name:                 Optional[str]      = None
    enabled:                  Optional[bool]     = None
    action:                   Optional[str]      = None
    action_arguments:         Optional[str]      = None
    action_type:              Optional[str]      = None
    action_context:           Optional[str]      = None
    principal_id:             Optional[str]      = None
    working_directory:        Optional[str]      = None
    creation_time:            Optional[datetime] = None
    last_run_time:            Optional[datetime] = None
    last_successful_run_time: Optional[datetime] = None
    trigger_type:             Optional[str]      = None
    trigger_description:      Optional[str]      = None


class ScheduledTasksNormalizer(Normalizer):
    plugin_name = "scheduled_tasks"

    ecs_mapping = {
        "principal_id":      "user.name",
        "working_directory": "process.working_directory",
    }

    def parse_entry(self, raw):
        return ScheduledTaskEntry(
            task_name                = raw.get("Task Name"),
            display_name             = raw.get("Display Name"),
            key_name                 = raw.get("Key Name"),
            enabled                  = raw.get("Enabled"),
            action                   = raw.get("Action"),
            action_arguments         = raw.get("Action Arguments"),
            action_type              = raw.get("Action Type"),
            action_context           = raw.get("Action Context"),
            principal_id             = raw.get("Principal ID"),
            working_directory        = raw.get("Working Directory"),
            creation_time            = parse_vol3_time(raw.get("Creation Time")),
            last_run_time            = parse_vol3_time(raw.get("Last Run Time")),
            last_successful_run_time = parse_vol3_time(raw.get("Last Successful Run Time")),
            trigger_type             = raw.get("Trigger Type"),
            trigger_description      = raw.get("Trigger Description"),
        )

    def get_timestamp(self, entry, ctx):
        # Prefer successful execution, then last execution,
        # creation time and finally capture time.
        return (
            entry.last_successful_run_time
            or entry.last_run_time
            or entry.creation_time
            or ctx.dump_time
        )

    def to_ecs_extras(self, entry, ctx):
        extras: dict[str, Any] = {
            "event.category": ["configuration", "iam"],
            "event.type":     ["info"],
        }
        # Only executable actions populate process fields.
        # Accept both Exe and Exec.
        # Other action types include COM handlers and email.
        if entry.action_type in ("Exe", "Exec"):
            if entry.action:
                extras["process.executable"] = entry.action
            cmd = _compose_command_line(entry.action, entry.action_arguments)
            if cmd:
                extras["process.command_line"] = cmd
        return extras


REGISTRY.register(ScheduledTasksNormalizer())
