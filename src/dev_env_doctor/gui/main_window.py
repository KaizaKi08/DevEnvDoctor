# ruff: noqa: E501
"""Main PySide6 window for read-only AI coding environment diagnostics."""

import socket
from collections import Counter

from PySide6.QtCore import Qt, QThread, QTimer, QUrl, Slot
from PySide6.QtGui import QCloseEvent, QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from dev_env_doctor import __version__
from dev_env_doctor.core.models import (
    Certainty,
    DiagnosticCategory,
    DiagnosticResult,
    ScanReport,
    Severity,
)
from dev_env_doctor.core.rules.mcp_rules import MCP_DOCS_URLS
from dev_env_doctor.core.scan_cancellation import ScanCancellation
from dev_env_doctor.core.scan_control import StopReason
from dev_env_doctor.core.scan_coordinator import DiagnosticEvent
from dev_env_doctor.gui.scan_worker import ScanWorker, _safe_diagnostic_event
from dev_env_doctor.privacy.redaction import redact_text
from dev_env_doctor.reports import export_file
from dev_env_doctor.reports.html_report import render_html_report
from dev_env_doctor.reports.json_report import (
    REVIEWED_RULE_IDS,
    diagnostic_text,
    render_json_report,
    safe_evidence,
)

_SEVERITY_LABELS = {
    "zh": {
        Severity.INFO.value: "信息",
        Severity.WARNING.value: "警告",
        Severity.ERROR.value: "错误",
    },
    "en": {
        Severity.INFO.value: "Info",
        Severity.WARNING.value: "Warning",
        Severity.ERROR.value: "Error",
    },
}
_STATUS_LABELS = {
    "zh": {
        "found": "发现",
        "passed": "通过",
        "skipped": "已跳过",
        "error": "错误",
    },
    "en": {
        "found": "Found",
        "passed": "Passed",
        "skipped": "Skipped",
        "error": "Error",
    },
}
_CATEGORY_LABELS = {
    "zh": {
        DiagnosticCategory.ENVIRONMENT.value: "基础开发环境",
        DiagnosticCategory.AI_TOOLS.value: "AI 编程工具",
        DiagnosticCategory.MCP.value: "MCP 配置",
    },
    "en": {
        DiagnosticCategory.ENVIRONMENT.value: "Developer environment",
        DiagnosticCategory.AI_TOOLS.value: "AI coding tools",
        DiagnosticCategory.MCP.value: "MCP configuration",
    },
}
_CERTAINTY_LABELS = {
    "zh": {
        Certainty.CONFIRMED.value: "已确认",
        Certainty.SUSPECTED.value: "推测",
        Certainty.UNVERIFIED.value: "无法确认",
    },
    "en": {
        Certainty.CONFIRMED.value: "Confirmed",
        Certainty.SUSPECTED.value: "Suspected",
        Certainty.UNVERIFIED.value: "Unverified",
    },
}
_UI_TEXT = {
    "zh": {
        "positioning": "AI 编程环境诊断医生",
        "subtitle": "面向 Windows AI 编程用户的本地环境诊断、故障定位与修复指导",
        "intro": "环境诊断帮助你检查 Codex、Claude Code、MCP 配置、Python、Node.js、Git 和 uv 等工具。扫描在后台运行，只读且离线优先。",
        "scan": "开始扫描",
        "cancel": "取消扫描",
        "select_project": "选择项目目录…",
        "project_none": "未选择项目：仅检查用户级配置",
        "project_selected": "项目",
        "language": "界面语言",
        "status_group": "诊断状态",
        "idle": "尚未开始扫描",
        "idle_desc": "点击“开始扫描”后检查当前用户环境；可选选择项目目录以检查项目级 MCP 配置。",
        "scanning": "正在扫描…",
        "scanning_desc": "扫描在后台运行；不会执行 MCP 命令或上传数据。",
        "done": "扫描完成，共 {count} 条诊断结果。",
        "done_desc": "按类别或状态筛选，选择一项查看诊断依据和修复步骤。",
        "failed": "扫描失败",
        "failed_desc": "无法完成环境检查。原始异常详情不会显示在此窗口中。",
        "cancelled": "扫描已取消",
        "cancelled_desc": "进程退出及资源清理已确认。",
        "timeout": "扫描超时",
        "timeout_desc": "扫描已达到时限，进程退出及资源清理已确认。",
        "cleanup": "资源清理未能确认，已禁止再次扫描和自动关闭。",
        "cancelling": "正在取消扫描",
        "cancelling_desc": "正在取消扫描；确认进程和资源清理后将关闭窗口。",
        "normal": "正常",
        "warning": "警告",
        "error": "错误",
        "unknown": "无法确认",
        "total": "诊断总数：{value}",
        "total_scanning": "诊断总数：扫描中",
        "total_unavailable": "诊断总数：不可用",
        "stats_unavailable": "统计暂不可用。",
        "stats_scanning": "扫描完成后显示统计。",
        "stats_failed": "扫描失败，暂无统计。",
        "stats_cancelled": "扫描已取消，暂无统计。",
        "stats_timeout": "扫描超时，暂无统计。",
        "stats_initial": "完成扫描后显示严重程度和状态统计。",
        "results": "诊断结果",
        "details": "诊断详情",
        "category_filter": "全部类别",
        "status_filter": "全部状态",
        "issues_only": "仅显示需处理项",
        "empty_initial": "尚未扫描。开始扫描后，结果会显示在这里。",
        "empty_none": "扫描完成，没有诊断项。",
        "empty_filtered": "当前筛选条件下没有诊断项。",
        "empty_scanning": "扫描进行中，结果将在完成后显示。",
        "empty_failed": "扫描失败，未能生成结果。",
        "empty_cancelled": "扫描已取消，未生成结果。",
        "empty_timeout": "扫描超时，未生成结果。",
        "select_diagnostic": "请选择一条诊断项",
        "no_evidence": "没有可安全展示的证据。",
        "summary": "摘要",
        "impact": "影响范围",
        "causes": "可能原因",
        "repair": "修复步骤",
        "suggestion": "建议",
        "evidence": "证据",
        "category": "类别",
        "certainty": "置信程度",
        "severity": "严重程度",
        "status": "状态",
        "installation": "安装位置",
        "docs": "官方文档",
        "open_docs": "打开官方文档",
        "technical_toggle": "显示技术诊断",
        "technical_group": "技术诊断",
        "export_json": "导出 JSON",
        "export_html": "导出 HTML",
        "footer": "离线优先 · 隐私优先 · 只读诊断。不会启动 MCP Server、执行配置命令或上传数据；只提取允许列表字段，不显示令牌/密钥值。",
        "project_title": "选择项目目录",
        "cause_fallback": "未提供具体原因；请结合诊断依据判断。",
        "impact_fallback": "见摘要。",
        "repair_fallback": "未提供修复步骤。",
        "no_action": "无需处理。",
    },
    "en": {
        "positioning": "AI Coding Environment Doctor",
        "subtitle": "Local diagnostics, troubleshooting, and repair guidance for Windows AI developers",
        "intro": "The environment check inspects Codex, Claude Code, MCP configuration, Python, Node.js, Git, and uv. Scans run in the background, stay read-only, and are offline-first.",
        "scan": "Run scan",
        "cancel": "Cancel",
        "select_project": "Select project folder…",
        "project_none": "No project selected: user-level configs only",
        "project_selected": "Project",
        "language": "Language",
        "status_group": "Diagnostic status",
        "idle": "Not started",
        "idle_desc": "Run a scan to check the current user environment. Optionally select a project folder to check project-level MCP configuration.",
        "scanning": "Scanning…",
        "scanning_desc": "The scan runs in the background; it does not execute MCP commands or upload data.",
        "done": "Scan complete: {count} diagnostic result(s).",
        "done_desc": "Filter by category or status, then select a result to see evidence and repair steps.",
        "failed": "Scan failed",
        "failed_desc": "The environment check could not be completed. Raw exception details are not shown.",
        "cancelled": "Scan cancelled",
        "cancelled_desc": "Process exit and resource cleanup were confirmed.",
        "timeout": "Scan timed out",
        "timeout_desc": "The scan reached its time limit; process exit and cleanup were confirmed.",
        "cleanup": "Resource cleanup could not be confirmed. New scans and automatic close are disabled.",
        "cancelling": "Cancelling scan",
        "cancelling_desc": "Cancelling; the window will close after process and resource cleanup are confirmed.",
        "normal": "Normal",
        "warning": "Warning",
        "error": "Error",
        "unknown": "Unconfirmed",
        "total": "Diagnostics: {value}",
        "total_scanning": "Diagnostics: scanning",
        "total_unavailable": "Diagnostics: unavailable",
        "stats_unavailable": "Statistics are unavailable.",
        "stats_scanning": "Statistics appear when the scan completes.",
        "stats_failed": "Scan failed; no statistics.",
        "stats_cancelled": "Scan cancelled; no statistics.",
        "stats_timeout": "Scan timed out; no statistics.",
        "stats_initial": "Severity and status statistics appear after a scan.",
        "results": "Results",
        "details": "Details",
        "category_filter": "All categories",
        "status_filter": "All statuses",
        "issues_only": "Actionable items only",
        "empty_initial": "Not scanned yet. Results will appear here after a scan.",
        "empty_none": "Scan complete; no diagnostics.",
        "empty_filtered": "No diagnostics match the current filters.",
        "empty_scanning": "Scanning; results will appear when it completes.",
        "empty_failed": "Scan failed; no results were produced.",
        "empty_cancelled": "Scan cancelled; no results were produced.",
        "empty_timeout": "Scan timed out; no results were produced.",
        "select_diagnostic": "Select a diagnostic",
        "no_evidence": "No evidence is available for safe display.",
        "summary": "Summary",
        "impact": "Impact",
        "causes": "Possible causes",
        "repair": "Repair steps",
        "suggestion": "Suggestion",
        "evidence": "Evidence",
        "category": "Category",
        "certainty": "Certainty",
        "severity": "Severity",
        "status": "Status",
        "installation": "Installation",
        "docs": "Documentation",
        "open_docs": "Open official docs",
        "technical_toggle": "Show technical diagnostics",
        "technical_group": "Technical diagnostics",
        "export_json": "Export JSON",
        "export_html": "Export HTML",
        "footer": "Offline-first · privacy-first · read-only. Does not start MCP servers, execute configured commands, or upload data; only allowlisted fields are extracted, never token or key values.",
        "project_title": "Select project folder",
        "cause_fallback": "No specific cause was provided; judge from the evidence.",
        "impact_fallback": "See summary.",
        "repair_fallback": "No repair steps were provided.",
        "no_action": "No action required.",
    },
}
_NO_SAFE_EVIDENCE = "没有可安全展示的证据。"
_MAX_DISPLAY_TEXT_LENGTH = 4096


class MainWindow(QMainWindow):
    """Display scan results and manage user-triggered background scans."""

    def __init__(self) -> None:
        super().__init__()
        try:
            hostname = socket.gethostname().strip()
        except OSError:
            hostname = ""
        self._machine_names = (
            tuple(dict.fromkeys((hostname, hostname.partition(".")[0]))) if hostname else ()
        )
        self.setWindowTitle(f"DevEnv Doctor {__version__}")
        self.resize(1180, 780)
        self.setMinimumSize(920, 620)
        self._language = "zh"
        self._project_root: str | None = None
        self._scan_thread: QThread | None = None
        self._scan_worker: ScanWorker | None = None
        self._scan_outcome_received = False
        self._cancellation: ScanCancellation | None = None
        self._close_pending = False
        self._cleanup_unconfirmed = False
        self._cleanup_owner: object | None = None
        self._current_report: ScanReport | None = None
        self._diagnostic_events: list[DiagnosticEvent] = []
        self._technical_report_available = False
        self._technical_error_code: str | None = None
        self._status_mode = "idle"
        self._status_count = 0
        self._status_error_code: str | None = None
        self._captions: dict[str, QLabel] = {}
        self._card_captions: dict[str, QLabel] = {}

        central_widget = QWidget(self)
        central_widget.setObjectName("centralWidget")
        self.setCentralWidget(central_widget)
        layout = QVBoxLayout(central_widget)
        layout.setContentsMargins(28, 22, 28, 18)
        layout.setSpacing(12)

        header = QHBoxLayout()
        title_column = QVBoxLayout()
        title_column.setSpacing(2)
        title = QLabel("DevEnv Doctor", central_widget)
        title.setObjectName("productTitleLabel")
        title.setStyleSheet("font-size: 28px; font-weight: 700; color: #0f172a;")
        title_column.addWidget(title)
        self._positioning_label = QLabel(central_widget)
        self._positioning_label.setObjectName("productPositioningLabel")
        self._positioning_label.setStyleSheet("font-size: 14px; font-weight: 600; color: #2563eb;")
        title_column.addWidget(self._positioning_label)
        self._subtitle_label = QLabel(central_widget)
        self._subtitle_label.setObjectName("subtitleLabel")
        self._subtitle_label.setWordWrap(True)
        self._subtitle_label.setStyleSheet("font-size: 12px; color: #475569;")
        title_column.addWidget(self._subtitle_label)
        header.addLayout(title_column, 1)
        self._language_label = QLabel(central_widget)
        self._language_label.setObjectName("languageLabel")
        self._language_label.setStyleSheet("font-size: 12px; color: #64748b;")
        header.addWidget(self._language_label)
        self._language_combo = QComboBox(central_widget)
        self._language_combo.setObjectName("languageCombo")
        self._language_combo.addItem("中文", "zh")
        self._language_combo.addItem("English", "en")
        self._language_combo.currentIndexChanged.connect(self._on_language_changed)
        header.addWidget(self._language_combo)
        layout.addLayout(header)

        self._intro_label = QLabel(central_widget)
        self._intro_label.setObjectName("introLabel")
        self._intro_label.setWordWrap(True)
        self._intro_label.setFrameShape(QFrame.Shape.StyledPanel)
        self._intro_label.setStyleSheet(
            "QLabel { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; "
            "padding: 10px 12px; color: #334155; }"
        )
        layout.addWidget(self._intro_label)

        actions = QHBoxLayout()
        self.scan_button = QPushButton(central_widget)
        self.scan_button.setObjectName("scanButton")
        self.scan_button.setStyleSheet(
            "QPushButton { background: #2563eb; color: white; font-weight: 600; padding: 8px 18px; "
            "border-radius: 6px; } QPushButton:disabled { background: #93c5fd; }"
        )
        self.scan_button.clicked.connect(self._start_scan)
        actions.addWidget(self.scan_button)
        self.cancel_button = QPushButton(central_widget)
        self.cancel_button.setObjectName("cancelButton")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self._cancel_scan)
        actions.addWidget(self.cancel_button)
        self.project_button = QPushButton(central_widget)
        self.project_button.setObjectName("selectProjectButton")
        self.project_button.clicked.connect(self._select_project)
        actions.addWidget(self.project_button)
        self._project_label = QLabel(central_widget)
        self._project_label.setObjectName("projectPathLabel")
        self._project_label.setWordWrap(False)
        self._project_label.setMaximumWidth(360)
        self._project_label.setStyleSheet("font-size: 12px; color: #64748b;")
        actions.addWidget(self._project_label)
        actions.addStretch(1)
        layout.addLayout(actions)

        progress_row = QHBoxLayout()
        self._progress_bar = QProgressBar(central_widget)
        self._progress_bar.setObjectName("scanProgressBar")
        self._progress_bar.setRange(0, 0)
        self._progress_bar.setTextVisible(False)
        self._progress_bar.setVisible(False)
        progress_row.addWidget(self._progress_bar, 1)
        layout.addLayout(progress_row)

        status_group = QGroupBox(central_widget)
        status_group.setObjectName("statusGroup")
        self._status_group = status_group
        status_layout = QVBoxLayout(status_group)
        status_layout.setContentsMargins(16, 10, 16, 10)
        status_layout.setSpacing(4)
        self._status_label = QLabel(status_group)
        self._status_label.setObjectName("statusLabel")
        self._status_label.setStyleSheet("font-size: 18px; font-weight: 600; color: #0f172a;")
        status_layout.addWidget(self._status_label)
        self._status_description_label = QLabel(status_group)
        self._status_description_label.setObjectName("statusDescriptionLabel")
        self._status_description_label.setWordWrap(True)
        self._status_description_label.setStyleSheet("color: #475569;")
        status_layout.addWidget(self._status_description_label)
        self._diagnostic_count_label = QLabel(status_group)
        self._diagnostic_count_label.setObjectName("diagnosticCountLabel")
        self._diagnostic_count_label.setStyleSheet("font-size: 12px; color: #64748b;")
        status_layout.addWidget(self._diagnostic_count_label)
        self._diagnostic_statistics_label = QLabel(status_group)
        self._diagnostic_statistics_label.setObjectName("diagnosticStatisticsLabel")
        self._diagnostic_statistics_label.setWordWrap(True)
        self._diagnostic_statistics_label.setStyleSheet("font-size: 11px; color: #64748b;")
        status_layout.addWidget(self._diagnostic_statistics_label)
        layout.addWidget(status_group)

        cards = QHBoxLayout()
        cards.setSpacing(10)
        self._normal_card, normal_caption, self._normal_value = self._summary_card(
            "normal", "normalCountLabel", cards
        )
        self._warning_card, warning_caption, self._warning_value = self._summary_card(
            "warning", "warningCountLabel", cards
        )
        self._error_card, error_caption, self._error_value = self._summary_card(
            "error", "errorCountLabel", cards
        )
        self._unknown_card, unknown_caption, self._unknown_value = self._summary_card(
            "unknown", "unknownCountLabel", cards
        )
        self._card_captions = {
            "normal": normal_caption,
            "warning": warning_caption,
            "error": error_caption,
            "unknown": unknown_caption,
        }
        layout.addLayout(cards)

        content_splitter = QSplitter(Qt.Orientation.Horizontal, central_widget)
        results_group = QGroupBox(content_splitter)
        results_group.setObjectName("resultsGroup")
        self._results_group = results_group
        results_layout = QVBoxLayout(results_group)
        filter_row = QHBoxLayout()
        self._category_combo = QComboBox(results_group)
        self._category_combo.setObjectName("categoryFilterCombo")
        self._category_combo.setMinimumWidth(150)
        self._category_combo.currentIndexChanged.connect(self._apply_filters)
        filter_row.addWidget(self._category_combo)
        self._status_combo = QComboBox(results_group)
        self._status_combo.setObjectName("statusFilterCombo")
        self._status_combo.setMinimumWidth(120)
        self._status_combo.currentIndexChanged.connect(self._apply_filters)
        filter_row.addWidget(self._status_combo)
        self._issues_only_checkbox = QCheckBox(results_group)
        self._issues_only_checkbox.setObjectName("issuesOnlyCheckBox")
        self._issues_only_checkbox.stateChanged.connect(self._apply_filters)
        filter_row.addWidget(self._issues_only_checkbox)
        filter_row.addStretch(1)
        results_layout.addLayout(filter_row)
        self._empty_state_label = QLabel(results_group)
        self._empty_state_label.setObjectName("emptyStateLabel")
        self._empty_state_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty_state_label.setWordWrap(True)
        results_layout.addWidget(self._empty_state_label)
        self._result_list = QListWidget(results_group)
        self._result_list.setObjectName("diagnosticListWidget")
        self._result_list.setWordWrap(True)
        self._result_list.currentItemChanged.connect(self._on_current_item_changed)
        results_layout.addWidget(self._result_list)
        content_splitter.addWidget(results_group)

        details_group = QGroupBox(content_splitter)
        details_group.setObjectName("detailsGroup")
        self._details_group = details_group
        details_layout = QVBoxLayout(details_group)
        details_layout.setContentsMargins(8, 8, 8, 8)
        detail_scroll = QScrollArea(details_group)
        detail_scroll.setWidgetResizable(True)
        detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        detail_content = QWidget(detail_scroll)
        detail_layout = QVBoxLayout(detail_content)
        detail_layout.setContentsMargins(4, 4, 12, 4)
        detail_layout.setSpacing(6)
        self._detail_title_label = self._detail_value_label(
            "detailTitleLabel", self._ui("select_diagnostic"), detail_content
        )
        self._detail_title_label.setStyleSheet("font-size: 17px; font-weight: 700; color: #0f172a;")
        detail_layout.addWidget(self._detail_title_label)

        meta_row = QHBoxLayout()
        self._detail_category_label = self._detail_value_label(
            "detailCategoryLabel", "—", detail_content
        )
        self._detail_certainty_label = self._detail_value_label(
            "detailCertaintyLabel", "—", detail_content
        )
        meta_row.addWidget(self._caption("category", detail_content))
        meta_row.addWidget(self._detail_category_label)
        meta_row.addSpacing(18)
        meta_row.addWidget(self._caption("certainty", detail_content))
        meta_row.addWidget(self._detail_certainty_label)
        meta_row.addStretch(1)
        detail_layout.addLayout(meta_row)

        state_row = QHBoxLayout()
        self._detail_severity_label = self._detail_value_label(
            "detailSeverityValueLabel", "", detail_content
        )
        self._detail_status_label = self._detail_value_label(
            "detailStatusValueLabel", "", detail_content
        )
        state_row.addWidget(self._caption("severity", detail_content))
        state_row.addWidget(self._detail_severity_label)
        state_row.addSpacing(18)
        state_row.addWidget(self._caption("status", detail_content))
        state_row.addWidget(self._detail_status_label)
        state_row.addStretch(1)
        detail_layout.addLayout(state_row)

        self._detail_summary_label = self._detail_value_label(
            "detailSummaryLabel", "", detail_content
        )
        detail_layout.addWidget(self._caption("summary", detail_content))
        detail_layout.addWidget(self._detail_summary_label)
        self._detail_impact_label = self._detail_value_label(
            "detailImpactLabel", "", detail_content
        )
        detail_layout.addWidget(self._caption("impact", detail_content))
        detail_layout.addWidget(self._detail_impact_label)
        self._detail_causes_label = self._detail_value_label(
            "detailCausesLabel", "", detail_content
        )
        detail_layout.addWidget(self._caption("causes", detail_content))
        detail_layout.addWidget(self._detail_causes_label)
        self._detail_repair_label = self._detail_value_label(
            "detailRepairLabel", "", detail_content
        )
        detail_layout.addWidget(self._caption("repair", detail_content))
        detail_layout.addWidget(self._detail_repair_label)
        self._suggestion_caption = self._caption("suggestion", detail_content)
        self._detail_suggestion_label = self._detail_value_label(
            "detailSuggestionLabel", "", detail_content
        )
        detail_layout.addWidget(self._suggestion_caption)
        detail_layout.addWidget(self._detail_suggestion_label)
        self._detail_evidence_label = self._detail_value_label(
            "detailEvidenceLabel", _NO_SAFE_EVIDENCE, detail_content
        )
        detail_layout.addWidget(self._caption("evidence", detail_content))
        detail_layout.addWidget(self._detail_evidence_label)
        self._detail_location_label = self._detail_value_label(
            "detailLocationLabel", "—", detail_content
        )
        detail_layout.addWidget(self._caption("installation", detail_content))
        detail_layout.addWidget(self._detail_location_label)
        self._detail_docs_label = self._detail_value_label("detailDocsLabel", "—", detail_content)
        detail_layout.addWidget(self._caption("docs", detail_content))
        detail_layout.addWidget(self._detail_docs_label)
        self._docs_button = QPushButton(self._ui("open_docs"), detail_content)
        self._docs_button.setObjectName("openDocsButton")
        self._docs_button.clicked.connect(self._open_docs)
        self._docs_button.setVisible(False)
        detail_layout.addWidget(self._docs_button)
        detail_layout.addStretch(1)
        detail_scroll.setWidget(detail_content)
        details_layout.addWidget(detail_scroll)
        content_splitter.addWidget(details_group)
        content_splitter.setStretchFactor(0, 1)
        content_splitter.setStretchFactor(1, 2)
        layout.addWidget(content_splitter, 1)

        technical_group = QGroupBox(central_widget)
        technical_group.setObjectName("technicalGroup")
        technical_layout = QVBoxLayout(technical_group)
        self._technical_diagnostics_label = QLabel(technical_group)
        self._technical_diagnostics_label.setObjectName("technicalDiagnosticsLabel")
        self._technical_diagnostics_label.setWordWrap(True)
        self._technical_diagnostics_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.NoTextInteraction
        )
        technical_layout.addWidget(self._technical_diagnostics_label)
        self._technical_group = technical_group
        self._technical_group.setVisible(False)
        layout.addWidget(technical_group)

        bottom_actions = QHBoxLayout()
        self.export_json_button = QPushButton(central_widget)
        self.export_json_button.setObjectName("exportJsonButton")
        self.export_json_button.setEnabled(False)
        self.export_json_button.clicked.connect(self._export_json_report)
        bottom_actions.addWidget(self.export_json_button)
        self.export_html_button = QPushButton(central_widget)
        self.export_html_button.setObjectName("exportHtmlButton")
        self.export_html_button.setEnabled(False)
        self.export_html_button.clicked.connect(self._export_html_report)
        bottom_actions.addWidget(self.export_html_button)
        bottom_actions.addStretch(1)
        self._technical_toggle = QCheckBox(central_widget)
        self._technical_toggle.setObjectName("technicalToggle")
        self._technical_toggle.toggled.connect(self._toggle_technical)
        bottom_actions.addWidget(self._technical_toggle)
        layout.addLayout(bottom_actions)

        self._privacy_footer = QLabel(central_widget)
        self._privacy_footer.setObjectName("privacyFooterLabel")
        self._privacy_footer.setWordWrap(True)
        self._privacy_footer.setStyleSheet("font-size: 11px; color: #64748b;")
        layout.addWidget(self._privacy_footer)

        self._clear_details()
        self._clear_technical_diagnostics()
        self._retranslate_ui()
        self._render_status()
        self._reset_summary_cards()
        self._diagnostic_count_label.setText(self._ui("total").format(value="—"))
        self._diagnostic_statistics_label.setText(self._ui("stats_initial"))
        self._set_empty_state(self._ui("empty_initial"))

    # ------------------------------------------------------------------ helpers
    def _ui(self, key: str) -> str:
        return _UI_TEXT[self._language].get(key, key)

    def _label(self, table: dict[str, dict[str, str]], value: object) -> str:
        return table[self._language].get(
            str(value), "未知" if self._language == "zh" else "Unknown"
        )

    def _severity_label(self, diagnostic: DiagnosticResult) -> str:
        value = self._severity_value(diagnostic)
        if value is None:
            return "未知" if self._language == "zh" else "Unknown"
        return self._label(_SEVERITY_LABELS, value)

    def _diagnostic_status_label(self, diagnostic: DiagnosticResult) -> str:
        value = self._status_value(diagnostic)
        if value is None:
            return "未知" if self._language == "zh" else "Unknown"
        return self._label(_STATUS_LABELS, value)

    def _category_label(self, diagnostic: DiagnosticResult) -> str:
        value = self._category_value(diagnostic)
        if value is None:
            return "未知" if self._language == "zh" else "Unknown"
        return self._label(_CATEGORY_LABELS, value)

    def _certainty_label(self, diagnostic: DiagnosticResult) -> str:
        value = self._certainty_value(diagnostic)
        if value is None:
            return "未知" if self._language == "zh" else "Unknown"
        return self._label(_CERTAINTY_LABELS, value)

    @staticmethod
    def _detail_caption(text: str, parent: QWidget) -> QLabel:
        label = QLabel(text, parent)
        label.setStyleSheet("font-weight: 600; color: #334155;")
        return label

    @staticmethod
    def _detail_value_label(object_name: str, text: str, parent: QWidget) -> QLabel:
        label = QLabel(text, parent)
        label.setObjectName(object_name)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        return label

    def _caption(self, key: str, parent: QWidget) -> QLabel:
        label = self._detail_caption(self._ui(key), parent)
        self._captions[key] = label
        return label

    def _summary_card(
        self, key: str, value_object_name: str, parent_layout: QHBoxLayout
    ) -> tuple[QFrame, QLabel, QLabel]:
        card = QFrame(self)
        card.setObjectName(f"{key}SummaryCard")
        card.setStyleSheet(
            "QFrame { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; }"
        )
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(14, 8, 14, 8)
        caption = QLabel(self._ui(key), card)
        caption.setStyleSheet("font-size: 12px; color: #64748b;")
        value = QLabel("—", card)
        value.setObjectName(value_object_name)
        color = {
            "normal": "#15803d",
            "warning": "#b45309",
            "error": "#b91c1c",
            "unknown": "#475569",
        }[key]
        value.setStyleSheet(f"font-size: 26px; font-weight: 700; color: {color};")
        card_layout.addWidget(caption)
        card_layout.addWidget(value)
        parent_layout.addWidget(card, 1)
        return card, caption, value

    def _reset_summary_cards(self) -> None:
        for value in (
            self._normal_value,
            self._warning_value,
            self._error_value,
            self._unknown_value,
        ):
            value.setText("—")

    def _set_empty_state(self, text: str) -> None:
        self._empty_state_label.setText(text)
        self._empty_state_label.setVisible(self._result_list.count() == 0)
        self._result_list.setVisible(self._result_list.count() > 0)

    def _toggle_technical(self, checked: bool) -> None:
        self._technical_group.setVisible(bool(checked))

    # -------------------------------------------------------------- public UI
    def _retranslate_ui(self) -> None:
        self._positioning_label.setText(self._ui("positioning"))
        self._subtitle_label.setText(self._ui("subtitle"))
        self._intro_label.setText(self._ui("intro"))
        self._language_label.setText(self._ui("language"))
        self.scan_button.setText(self._ui("scan"))
        self.cancel_button.setText(self._ui("cancel"))
        self.project_button.setText(self._ui("select_project"))
        self.export_json_button.setText(self._ui("export_json"))
        self.export_html_button.setText(self._ui("export_html"))
        self._technical_toggle.setText(self._ui("technical_toggle"))
        self._privacy_footer.setText(self._ui("footer"))
        self._status_group.setTitle(self._ui("status_group"))
        self._results_group.setTitle(self._ui("results"))
        self._details_group.setTitle(self._ui("details"))
        for key, caption in self._card_captions.items():
            caption.setText(self._ui(key))
        for key, caption in self._captions.items():
            caption.setText(self._ui(key))
        self._update_project_label()
        self._populate_filter_combos()
        self._technical_group.setTitle(self._ui("technical_group"))
        self._render_status()
        if self._current_report is not None:
            self._update_summary(self._current_report)
        self._apply_filters()
        self._refresh_detail()

    def _populate_filter_combos(self) -> None:
        category = self._category_combo.currentData()
        status = self._status_combo.currentData()
        self._category_combo.blockSignals(True)
        self._status_combo.blockSignals(True)
        self._category_combo.clear()
        self._category_combo.addItem(self._ui("category_filter"), None)
        for value in (
            DiagnosticCategory.ENVIRONMENT.value,
            DiagnosticCategory.AI_TOOLS.value,
            DiagnosticCategory.MCP.value,
        ):
            self._category_combo.addItem(_CATEGORY_LABELS[self._language][value], value)
        self._status_combo.clear()
        self._status_combo.addItem(self._ui("status_filter"), None)
        for value in ("normal", "warning", "error", "unknown"):
            self._status_combo.addItem(self._ui(value), value)
        for combo, wanted in ((self._category_combo, category), (self._status_combo, status)):
            index = combo.findData(wanted)
            if index >= 0:
                combo.setCurrentIndex(index)
        self._issues_only_checkbox.setText(self._ui("issues_only"))
        self._category_combo.blockSignals(False)
        self._status_combo.blockSignals(False)

    def _update_project_label(self) -> None:
        if self._project_root:
            self._project_label.setText(f"{self._ui('project_selected')}: {self._project_root}")
            self._project_label.setToolTip(self._project_root)
        else:
            self._project_label.setText(self._ui("project_none"))
            self._project_label.setToolTip("")

    def _select_project(self) -> None:
        directory = QFileDialog.getExistingDirectory(
            self, self._ui("project_title"), self._project_root or ""
        )
        if directory:
            self._project_root = directory
            self._update_project_label()

    def _language_changed(self) -> None:
        self._language = self._language_combo.currentData() or "zh"
        self._retranslate_ui()

    @Slot()
    def _on_language_changed(self, _index: int) -> None:
        self._language_changed()

    def _refresh_detail(self) -> None:
        self._on_current_item_changed(self._result_list.currentItem(), None)

    def _render_technical_diagnostics(self) -> None:
        if not self._diagnostic_events:
            lines = ["尚未获取阶段事件。"]
            if self._technical_error_code is not None:
                lines.append(f"最终安全错误代码={self._technical_error_code}")
            lines.append("报告正式返回=" + ("是" if self._technical_report_available else "未确认"))
            self._technical_diagnostics_label.setText("\n".join(lines))
            return

        lines: list[str] = []
        for index, event in enumerate(self._diagnostic_events, start=1):
            parts = [
                f"{index}. 阶段={self._diagnostic_value(event.stage)}",
                f"Coordinator={event.coordinator_state}",
                f"Supervisor={event.supervisor_state}",
                f"Worker退出={self._diagnostic_value(event.worker_exit)}",
                f"Job={self._diagnostic_value(event.job_status)}",
                f"IPC={self._diagnostic_value(event.ipc_status)}",
                f"辅助线程={self._diagnostic_value(event.helper_threads)}",
                f"父端资源={self._diagnostic_value(event.parent_resources)}",
            ]
            if event.error_code is not None:
                parts.append(f"错误代码={event.error_code}")
            if event.failure_category is not None:
                parts.append(f"故障分类={self._diagnostic_value(event.failure_category)}")
            if event.worker_exit_reason is not None:
                parts.append(f"退出原因={self._diagnostic_value(event.worker_exit_reason)}")
            lines.append("；".join(parts))

        report_state = "是" if self._technical_report_available else "未确认"
        lines.append(f"报告正式返回={report_state}")
        if self._technical_error_code is not None:
            lines.append(f"最终安全错误代码={self._technical_error_code}")
        self._technical_diagnostics_label.setText("\n".join(lines))

    @Slot(object)
    def _on_diagnostic_event(self, event: object) -> None:
        safe_event = _safe_diagnostic_event(event)
        if safe_event is None:
            return
        self._diagnostic_events.append(safe_event)
        self._render_technical_diagnostics()

    def _clear_technical_diagnostics(self) -> None:
        self._diagnostic_events.clear()
        self._technical_report_available = False
        self._technical_error_code = None
        self._technical_diagnostics_label.setText("尚未获取技术诊断。")

    @staticmethod
    def _diagnostic_value(value: object) -> str:
        candidate = getattr(value, "value", None)
        return candidate if isinstance(candidate, str) else "NOT_OBSERVED"

    def _render_status(self) -> None:
        if self._language == "zh":
            self._render_status_zh()
        else:
            self._render_status_en()
        self._update_statusbar()

    def _update_statusbar(self) -> None:
        messages = {
            "idle": "就绪" if self._language == "zh" else "Ready",
            "scanning": "正在扫描…" if self._language == "zh" else "Scanning…",
            "done": "扫描完成" if self._language == "zh" else "Scan complete",
            "failed": "扫描失败" if self._language == "zh" else "Scan failed",
            "cancelled": "扫描已取消" if self._language == "zh" else "Scan cancelled",
            "timeout": "扫描超时" if self._language == "zh" else "Scan timed out",
            "cancelling": "扫描仍在运行" if self._language == "zh" else "Scan still running",
        }
        self.statusBar().showMessage(messages.get(self._status_mode, ""))

    def _render_status_zh(self) -> None:
        mode = self._status_mode
        if mode == "idle":
            self._status_label.setText("尚未开始扫描")
            self._status_description_label.setText(
                "点击“开始扫描”后检查当前用户环境；可选选择项目目录以检查项目级 MCP 配置。"
            )
        elif mode == "scanning":
            self._status_label.setText("正在扫描…")
            self._status_description_label.setText("扫描在后台运行；不会执行 MCP 命令或上传数据。")
        elif mode == "done":
            self._status_label.setText(f"扫描完成，共 {self._status_count} 条诊断结果。")
            self._status_description_label.setText(
                "按类别或状态筛选，选择一项查看诊断依据和修复步骤。"
            )
        elif mode == "cancelling":
            self._status_label.setText("正在取消扫描")
            self._status_description_label.setText("正在取消扫描；确认进程和资源清理后将关闭窗口。")
        elif mode == "cancelled":
            self._status_label.setText("扫描已取消")
            self._status_description_label.setText("进程退出及资源清理已确认。")
        elif mode == "timeout":
            self._status_label.setText("扫描超时")
            self._status_description_label.setText("扫描已达到时限，进程退出及资源清理已确认。")
        else:
            self._status_label.setText("扫描失败")
            if self._status_error_code == "CLEANUP_UNCONFIRMED":
                self._status_description_label.setText(
                    "资源清理未能确认，已禁止再次扫描和自动关闭。"
                )
            else:
                self._status_description_label.setText(
                    "无法完成环境检查。原始异常详情不会显示在此窗口中。"
                )

    def _render_status_en(self) -> None:
        mode = self._status_mode
        if mode == "idle":
            self._status_label.setText("Not started")
            self._status_description_label.setText(self._ui("idle_desc"))
        elif mode == "scanning":
            self._status_label.setText("Scanning…")
            self._status_description_label.setText(self._ui("scanning_desc"))
        elif mode == "done":
            self._status_label.setText(f"Scan complete: {self._status_count} diagnostic result(s).")
            self._status_description_label.setText(self._ui("done_desc"))
        elif mode == "cancelling":
            self._status_label.setText("Cancelling scan")
            self._status_description_label.setText(self._ui("cancelling_desc"))
        elif mode == "cancelled":
            self._status_label.setText("Scan cancelled")
            self._status_description_label.setText(self._ui("cancelled_desc"))
        elif mode == "timeout":
            self._status_label.setText("Scan timed out")
            self._status_description_label.setText(self._ui("timeout_desc"))
        else:
            self._status_label.setText("Scan failed")
            self._status_description_label.setText(
                self._ui("cleanup")
                if self._status_error_code == "CLEANUP_UNCONFIRMED"
                else self._ui("failed_desc")
            )

    # ------------------------------------------------------------- model helpers
    @staticmethod
    def _severity_value(diagnostic: DiagnosticResult) -> str | None:
        severity = diagnostic.severity
        if isinstance(severity, Severity):
            return severity.value
        if isinstance(severity, str) and severity in _SEVERITY_LABELS["zh"]:
            return severity
        return None

    @staticmethod
    def _status_value(diagnostic: DiagnosticResult) -> str | None:
        status = diagnostic.status
        return status if isinstance(status, str) and status in _STATUS_LABELS["zh"] else None

    @staticmethod
    def _category_value(diagnostic: DiagnosticResult) -> str | None:
        category = diagnostic.category
        if isinstance(category, DiagnosticCategory):
            return category.value
        if isinstance(category, str) and category in _CATEGORY_LABELS["zh"]:
            return category
        return None

    @staticmethod
    def _certainty_value(diagnostic: DiagnosticResult) -> str | None:
        certainty = diagnostic.certainty
        if isinstance(certainty, Certainty):
            return certainty.value
        if isinstance(certainty, str) and certainty in _CERTAINTY_LABELS["zh"]:
            return certainty
        return None

    def _display_title(self, diagnostic: DiagnosticResult) -> str:
        if not isinstance(diagnostic.rule_id, str) or diagnostic.rule_id not in REVIEWED_RULE_IDS:
            return "未审核的诊断项" if self._language == "zh" else "Unreviewed diagnostic"
        title, _, _ = diagnostic_text(diagnostic)
        return self._display_text(
            title, fallback="诊断标题不可用。" if self._language == "zh" else "Title unavailable."
        )

    def _display_text(
        self,
        text: object,
        *,
        fallback: str = "",
        allow_empty: bool = False,
    ) -> str:
        if not isinstance(text, str) or len(text) > _MAX_DISPLAY_TEXT_LENGTH:
            return fallback
        if not allow_empty and not text.strip():
            return fallback
        try:
            redacted = redact_text(text, machine_names=self._machine_names)
        except Exception:
            return fallback
        return (
            redacted
            if isinstance(redacted, str) and len(redacted) <= _MAX_DISPLAY_TEXT_LENGTH
            else fallback
        )

    def _detail_text(self, value: object, fallback: str = "") -> str:
        return self._display_text(value, fallback=fallback, allow_empty=True)

    @staticmethod
    def _safe_evidence(diagnostic: DiagnosticResult) -> list[str]:
        return safe_evidence(diagnostic)

    def _clear_details(self) -> None:
        self._detail_title_label.setText(self._ui("select_diagnostic"))
        self._detail_category_label.setText("—")
        self._detail_certainty_label.setText("—")
        self._detail_summary_label.clear()
        self._detail_impact_label.clear()
        self._detail_causes_label.clear()
        self._detail_repair_label.clear()
        self._detail_severity_label.clear()
        self._detail_status_label.clear()
        self._detail_suggestion_label.clear()
        self._detail_evidence_label.setText(self._ui("no_evidence"))
        self._detail_location_label.setText("—")
        self._detail_docs_label.setText("—")
        self._docs_button.setVisible(False)
        self._set_suggestion_visible(True)

    def _set_suggestion_visible(self, visible: bool) -> None:
        self._detail_suggestion_label.setVisible(visible)
        self._suggestion_caption.setVisible(visible)

    def _show_detail(self, diagnostic: DiagnosticResult) -> None:
        reviewed = isinstance(diagnostic.rule_id, str) and diagnostic.rule_id in REVIEWED_RULE_IDS
        if reviewed:
            raw_title, raw_summary, raw_suggestion = diagnostic_text(diagnostic)
            title = self._display_text(
                raw_title,
                fallback="诊断标题不可用。" if self._language == "zh" else "Title unavailable.",
            )
            summary = self._display_text(
                raw_summary,
                fallback="摘要不可用。" if self._language == "zh" else "Summary unavailable.",
            )
            suggestion = self._display_text(
                raw_suggestion,
                fallback="建议不可用。" if self._language == "zh" else "Suggestion unavailable.",
                allow_empty=True,
            )
            evidence = self._safe_evidence(diagnostic)
        else:
            title = "未审核的诊断项" if self._language == "zh" else "Unreviewed diagnostic"
            summary = (
                "此诊断项的文本尚未审核，暂不显示。"
                if self._language == "zh"
                else "This diagnostic has not been reviewed and is not displayed."
            )
            suggestion = ""
            evidence = []

        self._detail_title_label.setText(title)
        self._detail_category_label.setText(self._category_label(diagnostic))
        self._detail_certainty_label.setText(self._certainty_label(diagnostic))
        self._detail_summary_label.setText(summary)
        self._detail_severity_label.setText(self._severity_label(diagnostic))
        self._detail_status_label.setText(self._diagnostic_status_label(diagnostic))
        self._detail_suggestion_label.setText(suggestion)
        passed = self._status_value(diagnostic) == "passed"
        causes = [
            self._display_text(item, fallback="")
            for item in diagnostic.possible_causes
            if isinstance(item, str)
        ]
        causes = [item for item in causes if item]
        self._detail_causes_label.setText(
            "\n".join(f"• {item}" for item in causes)
            if causes
            else self._ui("no_action" if passed else "cause_fallback")
        )
        impact = self._display_text(diagnostic.impact, fallback="", allow_empty=True)
        self._detail_impact_label.setText(impact or self._ui("impact_fallback"))
        steps = [
            self._display_text(item, fallback="")
            for item in diagnostic.repair_steps
            if isinstance(item, str)
        ]
        steps = [item for item in steps if item]
        self._detail_repair_label.setText(
            "\n".join(f"{index}. {item}" for index, item in enumerate(steps, start=1))
            if steps
            else self._ui("no_action" if passed else "repair_fallback")
        )
        self._set_suggestion_visible(bool(suggestion) and not steps)
        location = self._display_text(diagnostic.install_location, fallback="", allow_empty=True)
        self._detail_location_label.setText(location or "—")
        docs = diagnostic.docs_url
        if isinstance(docs, str) and docs in MCP_DOCS_URLS:
            self._detail_docs_label.setText(docs)
            self._docs_button.setVisible(True)
        else:
            self._detail_docs_label.setText("—")
            self._docs_button.setVisible(False)
        self._detail_evidence_label.setText(
            "\n".join(
                self._display_text(item, fallback=self._ui("no_evidence")) for item in evidence
            )
            if evidence
            else self._ui("no_evidence")
        )

    def _open_docs(self) -> None:
        diagnostic = self._current_diagnostic()
        if diagnostic is None:
            return
        docs = diagnostic.docs_url
        if isinstance(docs, str) and docs in MCP_DOCS_URLS:
            QDesktopServices.openUrl(QUrl(docs))

    def _current_diagnostic(self) -> DiagnosticResult | None:
        item = self._result_list.currentItem()
        if item is None:
            return None
        diagnostic = item.data(Qt.ItemDataRole.UserRole)
        return diagnostic if isinstance(diagnostic, DiagnosticResult) else None

    def _on_current_item_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        diagnostic = current.data(Qt.ItemDataRole.UserRole) if current is not None else None
        if not isinstance(diagnostic, DiagnosticResult):
            self._clear_details()
            return
        self._show_detail(diagnostic)

    # ---------------------------------------------------------------- summary
    def _update_summary(self, report: ScanReport) -> None:
        try:
            diagnostics = report.diagnostics
            if not isinstance(diagnostics, list) or any(
                not isinstance(item, DiagnosticResult) for item in diagnostics
            ):
                raise TypeError("invalid diagnostics collection")
            severities = [self._severity_value(item) for item in diagnostics]
            statuses = [self._status_value(item) for item in diagnostics]
            severity_counts = Counter(value for value in severities if value is not None)
            status_counts = Counter(value for value in statuses if value is not None)
            total = len(diagnostics)
            error_count = sum(
                1 for item in diagnostics if self._severity_value(item) == Severity.ERROR.value
            )
            warning_count = sum(
                1 for item in diagnostics if self._severity_value(item) == Severity.WARNING.value
            )
            unknown_count = sum(
                1
                for item in diagnostics
                if self._severity_value(item) not in {Severity.ERROR.value, Severity.WARNING.value}
                and (
                    self._status_value(item) == "skipped"
                    or self._certainty_value(item) == Certainty.UNVERIFIED.value
                )
            )
            normal_count = total - error_count - warning_count - unknown_count
        except Exception:
            self._diagnostic_count_label.setText(self._ui("total_unavailable"))
            self._diagnostic_statistics_label.setText(self._ui("stats_unavailable"))
            self._reset_summary_cards()
            return

        self._normal_value.setText(str(normal_count))
        self._warning_value.setText(str(warning_count))
        self._error_value.setText(str(error_count))
        self._unknown_value.setText(str(unknown_count))
        self._diagnostic_count_label.setText(self._ui("total").format(value=total))
        if self._language == "zh":
            self._diagnostic_statistics_label.setText(
                "严重程度："
                f"错误 {severity_counts[Severity.ERROR.value]} · "
                f"警告 {severity_counts[Severity.WARNING.value]} · "
                f"信息 {severity_counts[Severity.INFO.value]} · "
                f"未知 {severities.count(None)}；"
                "状态："
                f"错误 {status_counts['error']} · "
                f"通过 {status_counts['passed']} · "
                f"发现 {status_counts['found']} · "
                f"已跳过 {status_counts['skipped']} · "
                f"未知 {statuses.count(None)}"
            )
        else:
            self._diagnostic_statistics_label.setText(
                "Severity: "
                f"errors {severity_counts[Severity.ERROR.value]} · "
                f"warnings {severity_counts[Severity.WARNING.value]} · "
                f"info {severity_counts[Severity.INFO.value]} · "
                f"unknown {severities.count(None)}. "
                "Status: "
                f"errors {status_counts['error']} · passed {status_counts['passed']} · "
                f"found {status_counts['found']} · skipped {status_counts['skipped']} · "
                f"unknown {statuses.count(None)}"
            )

    # --------------------------------------------------------------- filtering
    def _diagnostic_matches(self, diagnostic: DiagnosticResult) -> bool:
        category = self._category_combo.currentData()
        status = self._status_combo.currentData()
        if category is not None and self._category_value(diagnostic) != category:
            return False
        if self._issues_only_checkbox.isChecked():
            severity = self._severity_value(diagnostic)
            certainty = self._certainty_value(diagnostic)
            state = self._status_value(diagnostic)
            if severity == Severity.ERROR.value or severity == Severity.WARNING.value:
                pass
            elif state == "skipped" or certainty == Certainty.UNVERIFIED.value:
                pass
            else:
                return False
        if status is None:
            return True
        severity = self._severity_value(diagnostic)
        state = self._status_value(diagnostic)
        certainty = self._certainty_value(diagnostic)
        if status == "error":
            return severity == Severity.ERROR.value
        if status == "warning":
            return severity == Severity.WARNING.value
        if status == "unknown":
            return severity not in {Severity.ERROR.value, Severity.WARNING.value} and (
                state == "skipped" or certainty == Certainty.UNVERIFIED.value
            )
        return (
            severity not in {Severity.ERROR.value, Severity.WARNING.value}
            and state != "skipped"
            and certainty != Certainty.UNVERIFIED.value
        )

    def _populate_result_list(self) -> None:
        report = self._current_report
        if report is None:
            return
        selected = self._current_diagnostic()
        self._result_list.blockSignals(True)
        self._result_list.clear()
        filtered = [
            diagnostic
            for diagnostic in report.diagnostics
            if isinstance(diagnostic, DiagnosticResult) and self._diagnostic_matches(diagnostic)
        ]
        for diagnostic in filtered:
            item = QListWidgetItem(
                f"{self._display_title(diagnostic)} · {self._severity_label(diagnostic)} · "
                f"{self._diagnostic_status_label(diagnostic)}"
            )
            item.setData(Qt.ItemDataRole.UserRole, diagnostic)
            self._result_list.addItem(item)
            if selected is diagnostic:
                self._result_list.setCurrentItem(item)
        self._result_list.blockSignals(False)
        if report.diagnostics and not filtered:
            self._set_empty_state(self._ui("empty_filtered"))
        elif filtered:
            self._set_empty_state("")
        elif report.diagnostics:
            self._set_empty_state(self._ui("empty_none"))
        else:
            self._set_empty_state(self._ui("empty_none"))
        if self._result_list.currentItem() is None:
            self._clear_details()

    @Slot()
    def _apply_filters(self, *_args: object) -> None:
        if self._current_report is None:
            return
        self._populate_result_list()

    def _populate_report(self, report: ScanReport) -> bool:
        self._set_export_buttons_enabled(False)
        if not isinstance(report, ScanReport) or not isinstance(report.diagnostics, list):
            return False
        if any(not isinstance(item, DiagnosticResult) for item in report.diagnostics):
            return False
        self._current_report = report
        self._update_summary(report)
        self._result_list.blockSignals(True)
        self._result_list.clear()
        self._result_list.blockSignals(False)
        self._clear_details()
        self._populate_result_list()
        if not export_file.report_export_allowed() or not self._machine_names:
            return True
        try:
            render_json_report(report, machine_names=self._machine_names)
            render_html_report(report, machine_names=self._machine_names)
        except Exception:
            return True
        self._set_export_buttons_enabled(True)
        return True

    def _set_export_buttons_enabled(self, enabled: bool) -> None:
        enabled = enabled and export_file.report_export_allowed() and bool(self._machine_names)
        self.export_json_button.setEnabled(enabled)
        self.export_html_button.setEnabled(enabled)

    # ------------------------------------------------------------------ export
    @Slot()
    def _export_json_report(self) -> None:
        """Save the current validated report only after explicit user action."""
        if not export_file.report_export_allowed() or not self._machine_names:
            self._set_export_buttons_enabled(False)
            return
        report = self._current_report
        if report is None or not self.export_json_button.isEnabled():
            return

        try:
            payload = render_json_report(report, machine_names=self._machine_names).encode("utf-8")
        except Exception:
            self._set_export_buttons_enabled(False)
            QMessageBox.warning(self, "无法导出报告", "当前报告无法安全导出。")
            return

        file_path, _selected_filter = QFileDialog.getSaveFileName(
            self,
            "导出 JSON 报告",
            "dev-env-doctor-report.json",
            "JSON 文件 (*.json)",
        )
        if not file_path:
            return

        try:
            export_file.write_report_file(file_path, payload)
        except PermissionError:
            self._set_export_buttons_enabled(False)
            return
        except OSError:
            QMessageBox.warning(self, "导出失败", "无法保存 JSON 报告。请检查所选位置。")
            return

        QMessageBox.information(self, "导出完成", "JSON 报告已保存。")

    @Slot()
    def _export_html_report(self) -> None:
        """Save a static HTML report after explicit user action."""
        if not export_file.report_export_allowed() or not self._machine_names:
            self._set_export_buttons_enabled(False)
            return
        report = self._current_report
        if report is None or not self.export_html_button.isEnabled():
            return

        try:
            payload = render_html_report(report, machine_names=self._machine_names).encode("utf-8")
        except Exception:
            self._set_export_buttons_enabled(False)
            QMessageBox.warning(self, "无法导出报告", "当前报告无法安全导出。")
            return

        file_path, _selected_filter = QFileDialog.getSaveFileName(
            self,
            "导出 HTML 报告",
            "dev-env-doctor-report.html",
            "HTML 文件 (*.html)",
        )
        if not file_path:
            return

        try:
            export_file.write_report_file(file_path, payload)
        except PermissionError:
            self._set_export_buttons_enabled(False)
            return
        except OSError:
            QMessageBox.warning(self, "导出失败", "无法保存 HTML 报告。请检查所选位置。")
            return

        QMessageBox.information(self, "导出完成", "HTML 报告已保存。")

    # ------------------------------------------------------------------- scan
    @Slot()
    def _start_scan(self) -> None:
        """Start one background scan in response to an explicit user action."""
        if self._scan_thread is not None or self._cleanup_unconfirmed:
            return

        thread = QThread(self)
        self._cancellation = ScanCancellation()
        worker = ScanWorker(self._cancellation, project_root=self._project_root)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.diagnostic_event.connect(self._on_diagnostic_event)
        worker.succeeded.connect(self._on_scan_succeeded)
        worker.failed.connect(self._on_scan_failed)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(self._on_scan_thread_finished)
        thread.finished.connect(thread.deleteLater)

        self._scan_thread = thread
        self._scan_worker = worker
        self._scan_outcome_received = False
        self._clear_technical_diagnostics()
        self._clear_report(self._ui("empty_scanning"))
        self._diagnostic_count_label.setText(self._ui("total_scanning"))
        self._diagnostic_statistics_label.setText(self._ui("stats_scanning"))
        self._reset_summary_cards()
        self.scan_button.setEnabled(False)
        self.cancel_button.setEnabled(True)
        self._progress_bar.setVisible(True)
        self._status_mode = "scanning"
        self._render_status()
        self.statusBar().showMessage(self._ui("scanning"))
        thread.start()

    @Slot()
    def _cancel_scan(self) -> None:
        if self._cancellation is not None and self._scan_thread is not None:
            accepted = self._cancellation.request()
            self.cancel_button.setEnabled(False)
            if accepted:
                self._status_mode = "cancelling"
                self._render_status()

    @Slot(object)
    def _on_scan_succeeded(self, report: ScanReport) -> None:
        """Keep the report in memory and render its reviewed fields."""
        try:
            rendered = self._populate_report(report)
        except Exception:
            rendered = False
        if not rendered:
            self._on_scan_failed()
            return

        self._scan_outcome_received = True
        self._technical_report_available = True
        self._technical_error_code = None
        self._render_technical_diagnostics()
        self._status_mode = "done"
        self._status_count = len(report.diagnostics)
        self._progress_bar.setVisible(False)
        self._render_status()
        self.statusBar().showMessage("扫描完成" if self._language == "zh" else "Scan complete")

    @Slot()
    def _on_scan_failed(self, _error_code: str = "SCAN_FAILED") -> None:
        """Present a generic failure without exposing exception contents."""
        self._scan_outcome_received = True
        self._technical_report_available = False
        self._technical_error_code = _error_code
        self._cleanup_unconfirmed = _error_code == "CLEANUP_UNCONFIRMED"
        self._render_technical_diagnostics()
        if _error_code == "SCAN_CANCELLED":
            empty_key, stats_key = "empty_cancelled", "stats_cancelled"
        elif _error_code == "SCAN_TIMED_OUT":
            empty_key, stats_key = "empty_timeout", "stats_timeout"
        else:
            empty_key, stats_key = "empty_failed", "stats_failed"
        self._clear_report(self._ui(empty_key))
        self._diagnostic_count_label.setText(self._ui("total").format(value="—"))
        self._diagnostic_statistics_label.setText(self._ui(stats_key))
        self._reset_summary_cards()
        self._progress_bar.setVisible(False)
        if _error_code == "SCAN_CANCELLED":
            self._status_mode = "cancelled"
        elif _error_code == "SCAN_TIMED_OUT":
            self._status_mode = "timeout"
        else:
            self._status_mode = "failed"
            self._status_error_code = _error_code
        self._render_status()
        self.statusBar().showMessage(
            "扫描已取消"
            if _error_code == "SCAN_CANCELLED" and self._language == "zh"
            else "扫描超时"
            if _error_code == "SCAN_TIMED_OUT" and self._language == "zh"
            else "扫描失败"
            if self._language == "zh"
            else self._ui(
                "cancelled"
                if _error_code == "SCAN_CANCELLED"
                else "timeout"
                if _error_code == "SCAN_TIMED_OUT"
                else "failed"
            )
        )

    @Slot()
    def _on_scan_thread_finished(self) -> None:
        """Release worker references and restore the scan action after exit."""
        if not self._scan_outcome_received:
            self._on_scan_failed("CLEANUP_UNCONFIRMED")
        if self._cleanup_unconfirmed and self._scan_worker is not None:
            self._cleanup_owner = self._scan_worker.cleanup_owner
        self._scan_worker = None
        self._scan_thread = None
        self.cancel_button.setEnabled(False)
        self.scan_button.setEnabled(not self._cleanup_unconfirmed)
        self._progress_bar.setVisible(False)
        if self._close_pending and not self._cleanup_unconfirmed:
            QTimer.singleShot(0, self.close)

    def _clear_report(self, empty_state: str) -> None:
        self._current_report = None
        self._set_export_buttons_enabled(False)
        self._result_list.clear()
        self._set_empty_state(empty_state)
        self._clear_details()
        self._result_list.setVisible(False)
        self._empty_state_label.setVisible(True)

    # ---------------------------------------------------------------- close
    def closeEvent(self, event: QCloseEvent) -> None:
        """Request cancellation; close only after confirmed cleanup and thread exit."""
        if self._cleanup_unconfirmed:
            event.ignore()
            return
        if self._scan_thread is not None:
            self._close_pending = True
            if self._cancellation is not None:
                self._cancellation.request(StopReason.WINDOW_CLOSE)
            self.cancel_button.setEnabled(False)
            self._status_mode = "cancelling"
            self._render_status()
            self.statusBar().showMessage(
                "扫描仍在运行" if self._language == "zh" else "Scan still running"
            )
            event.ignore()
            return
        super().closeEvent(event)
