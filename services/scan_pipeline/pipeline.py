"""One scan of a repository, remembered across runs."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from common.logging import get_logger, scan_id_var
from common.models import Finding
from common.report import Report, build_report
from services.code_validator_agent.validator import CodeValidator, ValidationResult
from services.memory.history import ChangeSet, record_scan, start_run
from services.memory.models import now
from services.memory.store import MemoryStore
from services.report_validator_agent.agent import ReportValidator, ReportVerdict
from services.scanner_agent.agent import ScannerAgent, ScanResult
from services.scanner_agent.toolbox import Toolbox

log = get_logger(__name__)


@dataclass
class PipelineResult:
    run_id: str
    scan: ScanResult
    validation: ValidationResult
    changes: ChangeSet
    report: Report
    report_verdict: ReportVerdict

    @property
    def complete(self) -> bool:
        return self.scan.complete and self.validation.complete


async def run_pipeline(
    repo: str,
    *,
    toolbox: Toolbox,
    model,
    memory: MemoryStore,
    settings=None,
    only_files: list[str] | None = None,
    judge_report: bool = False,
    run_id: str | None = None,
) -> PipelineResult:
    run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
    token = scan_id_var.set(run_id)
    try:
        run = start_run(memory, repo, run_id)

        scan = await ScannerAgent(toolbox, model, settings).scan(repo, only_files=only_files)
        validator = CodeValidator(toolbox, model, memory)
        validation = await validator.validate(repo, scan.findings)
        complete = scan.complete and validation.complete

        changes = record_scan(
            memory,
            repo,
            run_id,
            validation.validated,
            suppressed=validation.suppressed,
            complete=complete,
            scanned_files=set(only_files) if only_files is not None else None,
        )
        fixed: list[Finding] = [r.finding for r in changes.fixed]
        report = build_report(
            repo,
            validation.validated,
            suppressed=validation.suppressed,
            scan_complete=complete,
            changes={k: v.value for k, v in changes.tags.items()},
            fixed=fixed,
        )
        verdict = await ReportValidator(toolbox, model if judge_report else None).validate(
            report.model_dump(mode="json"), repo
        )

        run = run.model_copy(
            update={
                "finished_at": now(),
                "complete": complete,
                "candidates": len(scan.findings),
                "validated": len(validation.validated),
                "rejected": len(validation.rejected),
                "suppressed": len(validation.suppressed),
                "new": changes.new,
                "existing": changes.existing,
                "fixed": len(changes.fixed),
                "report_id": report.report_id,
                "errors": [*scan.errors, *validation.errors][:20],
            }
        )
        memory.save_run(run)
        log.info(
            "pipeline finished",
            extra={
                "repo": repo,
                "new": changes.new,
                "existing": changes.existing,
                "fixed": len(changes.fixed),
                "complete": complete,
            },
        )
        return PipelineResult(run_id, scan, validation, changes, report, verdict)
    finally:
        scan_id_var.reset(token)
