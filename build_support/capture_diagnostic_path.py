"""GUI-only runtime hook, ordered before PyInstaller's PySide6 runtime hook."""

from dev_env_doctor.core.diagnostic_path import capture_before_qt

capture_before_qt()
