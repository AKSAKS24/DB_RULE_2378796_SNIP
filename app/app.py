from fastapi import FastAPI, Body
from pydantic import BaseModel
from typing import List, Optional, Dict, Any, Tuple
import re

app = FastAPI(
    title="Rule 2378796 — Sensitive MARC SQL Field Scanner",
    version="2.0",
)

# ---------------------------------------------------------------------------
# Models (unified header + findings style)
# ---------------------------------------------------------------------------
class Finding(BaseModel):
    prog_name: Optional[str] = None
    incl_name: Optional[str] = None
    types: Optional[str] = None
    blockname: Optional[str] = None
    starting_line: Optional[int] = None
    ending_line: Optional[int] = None
    issues_type: Optional[str] = None      # "SensitiveFieldDirectAccess" | "SensitiveFieldJoinAccess"
    severity: Optional[str] = None         # always "error"
    message: Optional[str] = None
    suggestion: Optional[str] = None
    snippet: Optional[str] = None          # full line where issue occurs


class Unit(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: Optional[str] = ""
    class_implementation: Optional[str] = ""
    start_line: int = 0
    end_line: int = 0
    code: Optional[str] = ""
    findings: Optional[List[Finding]] = None


# ---------------------------------------------------------------------------
# Core SAP Note List
# ---------------------------------------------------------------------------
SENSITIVE_TABLES = {"MARC"}
SENSITIVE_FIELDS: Dict[str, str] = {
    "STAWN": "Create instance of /SAPSLL/CL_MM_CLS_SERVICE and call ->GET_COMMODITY_CODE_CLS",
    "EXPME": "Create instance of /SAPSLL/CL_MM_CLS_SERVICE and call ->GET_COMMODITY_CODE_DETAILS",
}

# ---------------------------------------------------------------------------
# Regex Knowledge
# ---------------------------------------------------------------------------
SQL_SELECT_BLOCK_RE = re.compile(
    r"\bSELECT\b(?P<select>.+?)\bFROM\b\s+(?P<table>\w+)(?P<rest>.*?)(?=(\bSELECT\b|$))",
    re.IGNORECASE | re.DOTALL,
)
JOIN_RE = re.compile(r"\bJOIN\s+(?P<table>\w+)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def get_line_snippet(text: str, start: int, end: int) -> str:
    """
    Return the full line in which the span (start, end) occurs.
    """
    line_start = text.rfind("\n", 0, start)
    if line_start == -1:
        line_start = 0
    else:
        line_start += 1

    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)

    return text[line_start:line_end]


def comment_field(field: str) -> str:
    f = field.upper()
    if f in SENSITIVE_FIELDS:
        return (
            f"Field {f} must NOT be read directly from MARC (SAP Note 2378796). "
            f"{SENSITIVE_FIELDS[f]}"
        )
    return ""


def make_finding(
    unit: Unit,
    src: str,
    base_start: int,
    match_start: int,
    match_end: int,
    issues_type: str,
    field: str,
) -> Finding:
    """
    Build a Finding with absolute line numbers and a single-line snippet.
    """
    line_in_block = src[:match_start].count("\n") + 1
    snippet_line = get_line_snippet(src, match_start, match_end)
    snippet_line_count = snippet_line.count("\n") + 1

    starting_line_abs = (base_start or 0) + line_in_block
    ending_line_abs = (base_start or 0) + line_in_block + snippet_line_count

    msg = comment_field(field)
    suggestion = SENSITIVE_FIELDS[field.upper()]

    return Finding(
        prog_name=unit.pgm_name,
        incl_name=unit.inc_name,
        types=unit.type,
        blockname=unit.name,
        starting_line=starting_line_abs,
        ending_line=ending_line_abs,
        issues_type=issues_type,
        severity="error",
        message=msg,
        suggestion=suggestion,
        snippet=snippet_line.replace("\n", "\\n"),
    )


# ---------------------------------------------------------------------------
# SQL Scanner (scan-only, no remediation)
# ---------------------------------------------------------------------------
def scan_unit_for_sensitive_sql(unit: Unit) -> Unit:
    src = unit.code or ""
    base_start = unit.start_line or 0
    findings: List[Finding] = []
    seen: set[Tuple[str, str, Tuple[int, int]]] = set()

    # 1) Direct SELECT on MARC
    for stmt in SQL_SELECT_BLOCK_RE.finditer(src):
        table = stmt.group("table").upper()
        stmt_text = stmt.group(0)
        span = stmt.span()

        # Only check MARC table
        if table in SENSITIVE_TABLES:
            for field in SENSITIVE_FIELDS:
                if re.search(rf"\b{field}\b", stmt_text, re.IGNORECASE):
                    key = (table, field.upper(), span)
                    if key in seen:
                        continue
                    seen.add(key)
                    f = make_finding(
                        unit=unit,
                        src=src,
                        base_start=base_start,
                        match_start=span[0],
                        match_end=span[1],
                        issues_type="SensitiveFieldDirectAccess",
                        field=field,
                    )
                    findings.append(f)

        # 2) JOIN parts for MARC+field usage
        rest_text = stmt.group("rest")
        rest_offset = stmt.start("rest")
        for jm in JOIN_RE.finditer(rest_text):
            jtable = jm.group("table").upper()
            if jtable in SENSITIVE_TABLES:
                jm_span_local = jm.span()
                jm_start_global = rest_offset + jm_span_local[0]
                jm_end_global = rest_offset + jm_span_local[1]

                for field in SENSITIVE_FIELDS:
                    if re.search(rf"\b{field}\b", rest_text, re.IGNORECASE):
                        key = (jtable, field.upper(), jm_span_local)
                        if key in seen:
                            continue
                        seen.add(key)
                        f = make_finding(
                            unit=unit,
                            src=src,
                            base_start=base_start,
                            match_start=jm_start_global,
                            match_end=jm_end_global,
                            issues_type="SensitiveFieldJoinAccess",
                            field=field,
                        )
                        findings.append(f)

    out_unit = Unit(**unit.model_dump())
    out_unit.findings = findings if findings else None
    return out_unit


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
@app.post("/remediate-array", response_model=List[Unit])
async def scan_2378796_array(units: List[Unit] = Body(...)):
    results: List[Unit] = []
    for u in units:
        res = scan_unit_for_sensitive_sql(u)
        if res.findings:
            results.append(res)
    return results


@app.post("/remediate", response_model=Unit)
async def scan_2378796_single(unit: Unit = Body(...)):
    return scan_unit_for_sensitive_sql(unit)


@app.get("/health")
async def health():
    return {"ok": True, "note": "2378796", "version": "2.0"}
