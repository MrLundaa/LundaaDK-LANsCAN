"""Scan history browser and baseline diff selector dialog."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from ..storage import StorageManager


class HistoryDialog(QDialog):
    """Browse past scans, load a snapshot, or select one as a diff baseline."""

    def __init__(self, storage: StorageManager, active_baseline_id: str | None = None, parent=None) -> None:
        super().__init__(parent)
        self.storage = storage
        self.active_baseline_id = active_baseline_id
        self.selected_action: str = ""      # "load" | "baseline" | "clear_baseline"
        self.selected_snap_id: str = ""

        self.setWindowTitle("Scan History & Diff Baselines")
        self.resize(680, 400)
        self._build_ui()
        self._populate()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        info = QLabel(
            "Select a past scan snapshot to <b>view it</b>, or set it as your <b>Diff Baseline</b> "
            "to highlight newly appeared, changed, or offline hosts."
        )
        info.setWordWrap(True)
        layout.addWidget(info)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Timestamp", "Target Range", "Mode", "Hosts", "Duration"])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.table.doubleClicked.connect(self._on_load)
        layout.addWidget(self.table, 1)

        btn_row = QHBoxLayout()
        self.load_btn = QPushButton("Load Snapshot")
        self.load_btn.clicked.connect(self._on_load)
        self.diff_btn = QPushButton("Diff Against Selected")
        self.diff_btn.clicked.connect(self._on_set_baseline)
        self.clear_diff_btn = QPushButton("Clear Diff")
        self.clear_diff_btn.clicked.connect(self._on_clear_baseline)
        self.del_btn = QPushButton("Delete")
        self.del_btn.clicked.connect(self._on_delete)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.reject)

        btn_row.addWidget(self.load_btn)
        btn_row.addWidget(self.diff_btn)
        btn_row.addWidget(self.clear_diff_btn)
        btn_row.addStretch()
        btn_row.addWidget(self.del_btn)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

    def _populate(self) -> None:
        self.snaps = self.storage.list_snapshots()
        self.table.setRowCount(len(self.snaps))
        for r, s in enumerate(self.snaps):
            ts = s["timestamp"].replace("T", " ")
            if s["id"] == self.active_baseline_id:
                ts += "  [Baseline]"
            items = [
                QTableWidgetItem(ts),
                QTableWidgetItem(s["target_range"]),
                QTableWidgetItem(s["mode"]),
                QTableWidgetItem(str(s["host_count"])),
                QTableWidgetItem(f"{s['duration_sec']}s"),
            ]
            items[0].setData(Qt.ItemDataRole.UserRole, s["id"])
            for c, it in enumerate(items):
                if c in (3, 4):
                    it.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.table.setItem(r, c, it)
        has_rows = len(self.snaps) > 0
        self.load_btn.setEnabled(has_rows)
        self.diff_btn.setEnabled(has_rows)
        self.del_btn.setEnabled(has_rows)
        if has_rows:
            self.table.selectRow(0)

    def _current_id(self) -> str:
        row = self.table.currentRow()
        if row < 0:
            return ""
        item = self.table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else ""

    def _on_load(self) -> None:
        sid = self._current_id()
        if not sid:
            return
        self.selected_action = "load"
        self.selected_snap_id = sid
        self.accept()

    def _on_set_baseline(self) -> None:
        sid = self._current_id()
        if not sid:
            return
        self.selected_action = "baseline"
        self.selected_snap_id = sid
        self.accept()

    def _on_clear_baseline(self) -> None:
        self.selected_action = "clear_baseline"
        self.accept()

    def _on_delete(self) -> None:
        sid = self._current_id()
        if not sid:
            return
        reply = QMessageBox.question(self, "Delete Snapshot", "Delete this saved scan snapshot?")
        if reply == QMessageBox.StandardButton.Yes:
            self.storage.delete_snapshot(sid)
            self._populate()
