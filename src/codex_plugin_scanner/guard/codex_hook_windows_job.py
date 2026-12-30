"""Import compatibility for launch commands stored before the process lease migration."""

from .native_process_stop_scope import windows_process_lease as assign_current_process_to_windows_hook_job

__all__ = ["assign_current_process_to_windows_hook_job"]
