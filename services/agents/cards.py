"""Agent cards (project guide, section 4.7): name, description, skills, endpoint and
authentication for each agent."""

from __future__ import annotations

from dataclasses import dataclass

from a2a import types as T

VERSION = "1.0.0"
JSON = "application/json"


@dataclass(frozen=True)
class SkillInfo:
    id: str
    name: str
    description: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class AgentInfo:
    name: str
    description: str
    port: int
    skills: tuple[SkillInfo, ...]


AGENTS: dict[str, AgentInfo] = {
    "scanner-agent": AgentInfo(
        "scanner-agent",
        "Finds vulnerabilities, bugs, code smells and errors by combining static analysis "
        "(analysis-mcp) with LLM review of the riskiest files (repo-mcp, RAG).",
        8201,
        (
            SkillInfo(
                "plan_scan",
                "Plan scan",
                "Import or clone the repository, inventory it, run static analysis and "
                "rank files; returns static findings and file groups for review.",
                ("scan", "static-analysis"),
            ),
            SkillInfo(
                "scan_files",
                "Scan files",
                "LLM review of one group of files; returns candidate findings.",
                ("scan", "llm"),
            ),
            SkillInfo(
                "scan_diff",
                "Scan diff",
                "Scan only the changed files of a pull request end to end.",
                ("scan", "pull-request"),
            ),
        ),
    ),
    "validator-agent": AgentInfo(
        "validator-agent",
        "Confirms or rejects candidate findings by re-reading the code, checking developer "
        "feedback and judging reachability; sets final severity and confidence.",
        8202,
        (
            SkillInfo(
                "validate_findings",
                "Validate findings",
                "Merge and validate candidate findings.",
                ("validation",),
            ),
        ),
    ),
    "report-agent": AgentInfo(
        "report-agent",
        "Builds the report draft from validated findings, with change tags since the last "
        "scan, fixed findings and a suppressed appendix.",
        8203,
        (
            SkillInfo(
                "build_report",
                "Build report",
                "Build (or rebuild after defects) the JSON report draft.",
                ("report",),
            ),
        ),
    ),
    "report-validator-agent": AgentInfo(
        "report-validator-agent",
        "Independently checks a report: evidence, paths and line ranges exist, counts match, "
        "no duplicates, well-formed ids; optional LLM judgement of the text.",
        8204,
        (
            SkillInfo(
                "validate_report",
                "Validate report",
                "Approve the report or return the defects to correct.",
                ("report", "validation"),
            ),
        ),
    ),
    "pr-gate-agent": AgentInfo(
        "pr-gate-agent",
        "Applies the deterministic PR gate policy and publishes the check and review.",
        8205,
        (
            SkillInfo(
                "decide_pr",
                "Decide PR",
                "Approve or block a pull request.",
                ("pull-request", "policy"),
            ),
            SkillInfo(
                "publish_result",
                "Publish result",
                "Post the decision to GitHub (Phase 10).",
                ("pull-request", "github"),
            ),
        ),
    ),
}


def agent_card(name: str, url: str) -> T.AgentCard:
    info = AGENTS[name]
    card = T.AgentCard(
        name=info.name,
        description=info.description,
        version=VERSION,
        supported_interfaces=[
            T.AgentInterface(url=url, protocol_binding="JSONRPC", protocol_version="1.0")
        ],
        provider=T.AgentProvider(organization="CodeGuardian AI", url="https://github.com/"),
        capabilities=T.AgentCapabilities(streaming=False, push_notifications=False),
        default_input_modes=[JSON],
        default_output_modes=[JSON],
        skills=[
            T.AgentSkill(
                id=s.id,
                name=s.name,
                description=s.description,
                tags=list(s.tags),
                input_modes=[JSON],
                output_modes=[JSON],
            )
            for s in info.skills
        ],
    )
    card.security_schemes["internalBearer"].http_auth_security_scheme.CopyFrom(
        T.HTTPAuthSecurityScheme(
            scheme="bearer",
            bearer_format="CodeGuardian signed internal token (HMAC-SHA256)",
            description="Issued by the Orchestrator for this agent; see common/a2a_auth.py",
        )
    )
    req = card.security_requirements.add()
    req.schemes["internalBearer"].SetInParent()
    return card
