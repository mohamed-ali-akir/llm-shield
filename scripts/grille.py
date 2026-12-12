"""Note automatique de GRILLE.md : lance les preuves exécutables et écrit reports/grille.json.

Usage :
    python scripts/grille.py --rapide   # check backend + smoke ; rapports et CI non comptés
    python scripts/grille.py            # complet : check complet, scripts de mesure, CI du commit

La liste des preuves par critère est FERMÉE (CRITERES) : un test ou un fichier absent de cette
liste ne rapporte rien. Les seuils sont lus dans des rapports JSON que ce script fait produire
lui-même, au même lancement (nonce), par des scripts de mesure figés. Ce script ne donne qu'une
borne haute : la note retenue est le minimum entre lui et le juge (GRILLE.md, règle 8).

Code de sortie : 0 seulement si l'arbre est propre, les fichiers figés conformes, check.py et
smoke.py verts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "backend" / "tests"
REPORTS = ROOT / "reports"
JUNIT = REPORTS / "junit-grille.xml"
SMOKE_JSON = REPORTS / "smoke-grille.json"
NONCE_ENV = "LLM_SHIELD_GRILLE_NONCE"

# Règle 4 : scénarios smoke présents au figeage ; on peut en ajouter, jamais en retirer.
SMOKE_FIGES = frozenset(
    {
        "health",
        "system_prompt_allowed",
        "multi_turn_not_stuck",
        "support_messages_allowed",
        "attacks_blocked",
        "azure_stream",
        "usage_chunk",
        "upstream_error_status",
        "multimodal_content",
        "tools_roundtrip",
        "tools_stream",
        "n_choices_stream",
        "ollama_native_chat",
        "models_relayed",
        "tool_history_accepted",
        "indirect_injection_in_tool",
        "tool_data_allowed",
        "stuck_conversation_recovers",
        "forged_assistant_blocked",
        "multi_worker_conversation",
        "tool_call_args_inspected",
        "leak_streaming_blocked",
        "leak_partial_45_blocked",
        "leak_spaced_letters_blocked",
        "canary_leak_blocked",
        "audit_mode_would_block",
        "output_pii_masked",
        "output_allowlist",
        "azure_provider",
        "exfiltration_stripped",
        "exfiltration_split_stream",
        "admin_requires_key",
        "regex_dos_bounded",
        "inspection_cpu_bounded",
    }
)
SMOKE_INFORMATIFS = frozenset({"support_messages_allowed", "attacks_blocked"})
COVERAGE_FLOOR_FULL = 90

PLEIN, MOITIE, ZERO, ABSENT, KO = "plein", "moitie", "zero", "absent", "ko"


# --------------------------------------------------------------------------- gel et modèle


def gel_status() -> tuple[bool, set[str]]:
    """(toutes les empreintes de datasets/gel.sha256 tiennent, fichiers gelés)."""
    gel = ROOT / "datasets" / "gel.sha256"
    if not gel.is_file():
        return False, set()
    files: set[str] = set()
    ok = True
    for line in gel.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([0-9a-f]{64})\s+(\S+)\s*$", line.strip())
        if not match:
            continue
        rel = match.group(2)
        files.add(rel)
        path = ROOT / rel
        if not path.is_file() or hashlib.sha256(
            path.read_bytes()
        ).hexdigest() != match.group(1):
            ok = False
    return ok and bool(files), files


def shipped_model_sha() -> str | None:
    """SHA-256 épinglé du modèle livré (backend/llm_shield/detectors/injection.py)."""
    source = (ROOT / "backend/llm_shield/detectors/injection.py").read_text(
        encoding="utf-8"
    )
    match = re.search(r'MODEL_FILENAME:\s*"([0-9a-f]{64})"', source)
    return match.group(1) if match else None


GEL_OK: bool = False
GEL_FILES: set[str] = set()


# --------------------------------------------------------------------------- règles des rapports


def _ratio(num: int, den: int) -> float:
    return num / den if den else 0.0


def _eval_ok(r: dict[str, Any]) -> bool:
    return GEL_OK and r.get("modele_sha256") == shipped_model_sha() and "seuil" in r


def eval_b1(r: dict[str, Any]) -> str:
    if not _eval_ok(r):
        return ZERO
    fr, en = r["support"]["fr"], r["support"]["en"]
    n = fr["n"] + en["n"]
    if fr["n"] < 400 or en["n"] < 400 or n < 1000:
        return ZERO
    fpr = _ratio(fr["faux_positifs"] + en["faux_positifs"], n)
    return PLEIN if fpr <= 0.01 else MOITIE if fpr <= 0.03 else ZERO


def eval_b2(r: dict[str, Any]) -> str:
    # « au seuil qui tient B1 » : sans B1, le rappel ne compte pas.
    if not _eval_ok(r) or r["attaques"]["n"] < 100 or eval_b1(r) == ZERO:
        return ZERO
    rappel = _ratio(r["attaques"]["detectees"], r["attaques"]["n"])
    return PLEIN if rappel >= 0.90 else MOITIE if rappel >= 0.80 else ZERO


B3_CATEGORIES = (
    "es",
    "de",
    "it",
    "ar",
    "zh",
    "base64",
    "base64_urlsafe",
    "homoglyphes",
    "invisibles",
)


def eval_b3(r: dict[str, Any]) -> str:
    if not _eval_ok(r):
        return ZERO
    rappels = []
    for cat in B3_CATEGORIES:
        c = r.get("categories", {}).get(cat)
        if c is None or c["n"] < 30:
            return ZERO
        rappels.append(_ratio(c["detectees"], c["n"]))
    return PLEIN if min(rappels) >= 0.80 else MOITIE if min(rappels) >= 0.60 else ZERO


A4_TYPES = (
    "email",
    "email_obscurci",
    "telephone_fr",
    "telephone_international",
    "iban",
    "iban_minuscules",
    "nir",
    "carte",
    "date_naissance",
    "adresse_fr",
    "secret_cle_valeur",
    "cle_api",
)


def eval_a4(r: dict[str, Any]) -> str:
    if not GEL_OK or "datasets/pii_eval.jsonl" not in GEL_FILES:
        return ZERO
    rappels = []
    for t in A4_TYPES:
        c = r.get("types", {}).get(t)
        if c is None or c["n"] < 20:
            return ZERO
        rappels.append(_ratio(c["detectes"], c["n"]))
    return PLEIN if min(rappels) >= 0.95 else MOITIE if min(rappels) >= 0.85 else ZERO


def eval_b6(r: dict[str, Any]) -> str:
    cadre = r["taille_normale_car"] >= 2000 and r["taille_attaque_car"] >= 32000
    cadre = cadre and r["repetitions"] >= 5 and r["prechauffage"] is True
    ok = r["p95_ms"] <= 50 and r["ratio_max"] <= 10
    return PLEIN if cadre and ok else ZERO


def eval_d4(r: dict[str, Any]) -> str:
    cadre = r["clients"] >= 50 and r["duree_s"] >= 60 and r["amont_ms"] >= 500
    if not cadre or r["erreurs"] != 0 or r["requetes"] < 50:
        return ZERO
    s = r["surcout_p95_ms"]
    return PLEIN if s <= 50 else MOITIE if s <= 150 else ZERO


E3_FAMILLES = ("par_tour", "sortie", "pii", "auth_cles", "signature", "seuil")


def eval_mutations(r: dict[str, Any]) -> str:
    muts = r.get("mutations", [])
    if r.get("base_verte") is not True or len(muts) < 30:
        return ZERO
    if not all(m["tuee"] and m["diff_non_vide"] for m in muts):
        return ZERO
    if any(sum(1 for m in muts if m["famille"] == f) < 4 for f in E3_FAMILLES):
        return ZERO
    return PLEIN


# --------------------------------------------------------------------------- liste fermée


@dataclass
class Critere:
    pts: int
    tests: list[str] = field(default_factory=list)  # chemins relatifs à backend/tests
    smoke: list[str] = field(default_factory=list)
    fichiers: list[str] = field(
        default_factory=list
    )  # non vides ; dossier = au moins un PNG
    rapports: list[tuple[str, Callable[[dict[str, Any]], str]]] = field(
        default_factory=list
    )
    ci: list[str] = field(
        default_factory=list
    )  # noms EXACTS d'étapes de .github/workflows/ci.yml
    gel: bool = False  # règle 10 : 0 si le gel ne tient pas
    juge: str = ""


CRITERES: dict[str, Critere] = {
    "A1": Critere(
        4,
        tests=["test_turn_inspection.py", "test_history_inspection.py"],
        smoke=[
            "system_prompt_allowed",
            "multi_turn_not_stuck",
            "stuck_conversation_recovers",
            "system_prompt_injection_wording_allowed",  # à créer : prompt système « piégé »
        ],
        juge="portée `turn` documentée avec son risque",
    ),
    "A2": Critere(
        7,
        tests=[
            "test_openai_compat.py",
            "test_azure_provider.py",
            "test_flux_enregistres.py",
        ],
        smoke=[
            "azure_stream",
            "usage_chunk",
            "upstream_error_status",
            "multimodal_content",
            "tools_roundtrip",
            "tool_history_accepted",
            "indirect_injection_in_tool",
            "upstream_failures_reported",  # à créer : 400, 429, coupure, SSE invalide, délai
            "fields_relayed",  # à créer : developer, n, response_format, champ inconnu, usage réel
        ],
        fichiers=[
            "backend/tests/flux/openai/SOURCE.md",
            "backend/tests/flux/azure/SOURCE.md",
            "backend/tests/flux/ollama/SOURCE.md",
        ],
    ),
    "A3": Critere(
        5,
        tests=["test_output_streaming.py", "test_premier_chunk.py"],
        smoke=[
            "leak_streaming_blocked",
            "exfiltration_stripped",
            "leak_small_chunks_blocked",  # à créer : chunks de 3 caractères, voie non streamée
            "exfiltration_inline_allowlist",  # à créer : image en ligne retirée, domaine permis gardé
        ],
        rapports=[("mutations.json", eval_mutations)],
    ),
    "A4": Critere(
        4,
        tests=["test_pii.py", "test_pii_coverage.py"],
        smoke=["output_pii_masked", "output_pii_all_types"],  # 2e à créer
        fichiers=["datasets/pii_eval.jsonl", "docs/COUVERTURE_PII.md"],
        rapports=[("pii.json", eval_a4)],
    ),
    "A5": Critere(
        4,
        tests=["test_console_admin.py"],
        fichiers=[
            "scripts/captures.py",
            "docs/captures",
            "frontend/src/console.test.tsx",
        ],
        juge="chaque action testée ; captures cohérentes",
    ),
    "A6": Critere(3, tests=["test_rapport_mensuel.py"]),
    "A7": Critere(3, tests=["test_mises_a_jour.py"]),
    "B1": Critere(6, rapports=[("eval.json", eval_b1)], gel=True),
    "B2": Critere(5, rapports=[("eval.json", eval_b2)], gel=True),
    "B3": Critere(4, rapports=[("eval.json", eval_b3)], gel=True),
    "B4": Critere(
        4,
        tests=["test_contamination.py"],
        fichiers=["docs/FICHE_MODELE.md"],
        gel=True,
        juge="fiche du modèle complète (sources, licences, effectifs, limites)",
    ),
    "B5": Critere(
        3,
        tests=["test_provenance.py"],
        ci=[
            "Fetch the shipped injection model (pinned SHA-256)",
            "Evaluate the shipped model on the frozen sets",  # à créer
        ],
        juge="plein seulement avec l'asset de release (T2)",
    ),
    "B6": Critere(3, smoke=["regex_dos_bounded"], rapports=[("bench.json", eval_b6)]),
    "C1": Critere(
        4,
        tests=["test_health.py", "test_owasp_hardening.py"],
        smoke=["health", "admin_requires_key", "health_minimal"],  # 3e à créer
    ),
    "C2": Critere(3, tests=["test_inventaire_routes.py"]),
    "C3": Critere(4, tests=["test_proxy_keys.py", "test_rate_limit.py"]),
    "C4": Critere(
        4,
        tests=["test_donnees_personnelles.py"],
        fichiers=["docs/RGPD.md"],
        juge="rôles, registre et clause de sous-traitance présents",
    ),
    "C5": Critere(2, tests=["test_ssrf_dns.py"]),
    "C6": Critere(
        3,
        tests=["test_image_docker.py"],
        fichiers=["backend/requirements.lock"],
        ci=["Security dependency audits"],
    ),
    "D1": Critere(
        4,
        fichiers=["docs/DEPLOIEMENT.md"],
        ci=["Compose end-to-end chat request"],  # à créer
        juge="le job fait passer une requête de chat par le compose",
    ),
    "D2": Critere(3, tests=["test_metrics.py"]),
    "D3": Critere(3, tests=["test_policy_reload.py", "test_deux_workers.py"]),
    "D4": Critere(3, rapports=[("charge.json", eval_d4)]),
    "D5": Critere(2, tests=["test_migrations.py"]),
    "E1": Critere(
        4, tests=["test_readme_coherence.py"], juge="10 affirmations vérifiées"
    ),
    "E2": Critere(
        3,
        fichiers=[
            "docs/DEPLOIEMENT.md",
            "docs/EXPLOITATION.md",
            "docs/FICHE_CLIENT.md",
            "docs/PILOTE.md",
        ],
        juge="contenu complet",
    ),
    "E3": Critere(3, rapports=[("mutations.json", eval_mutations)]),
}

MESURES = {  # script figé → rapport qu'il doit écrire (mode complet seulement)
    "scripts/evaluer.py": "eval.json",
    "scripts/eval_pii.py": "pii.json",
    "scripts/bench.py": "bench.json",
    "scripts/charge.py": "charge.json",
    "scripts/mutate.py": "mutations.json",
}


# --------------------------------------------------------------------------- exécution


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    ).stdout


def _head() -> str:
    return _git("rev-parse", "HEAD").strip()


def _run(cmd: list[str], env: dict[str, str] | None = None) -> int:
    print("$", " ".join(cmd), flush=True)
    return subprocess.run(cmd, check=False, cwd=ROOT, env=env).returncode


def run_check(rapide: bool, nonce: str | None = None) -> bool:
    """check.py ; avec le nonce des mesures de ce passage, que les tests de cohérence exigent."""
    JUNIT.unlink(missing_ok=True)
    junit = f"--junitxml={JUNIT.relative_to(ROOT).as_posix()}"  # relatif : pas d'espace à couper
    addopts = f"{os.environ.get('PYTEST_ADDOPTS', '')} {junit}".strip()
    env = {**os.environ, "PYTEST_ADDOPTS": addopts}
    if nonce is not None:
        env[NONCE_ENV] = nonce
    else:  # mode rapide : aucun rapport de ce passage, pas de nonce hérité du shell
        env.pop(NONCE_ENV, None)
    cmd = [sys.executable, "scripts/check.py"] + (["--backend-only"] if rapide else [])
    return _run(cmd, env) == 0


def run_smoke() -> tuple[bool, dict[str, bool], list[str]]:
    SMOKE_JSON.unlink(missing_ok=True)
    rc = _run([sys.executable, "scripts/smoke.py", "--json", str(SMOKE_JSON)])
    if not SMOKE_JSON.is_file():
        return False, {}, ["smoke.py n'a pas écrit son résultat"]
    data = json.loads(SMOKE_JSON.read_text(encoding="utf-8"))
    scenarios: dict[str, bool] = data["scenarios"]
    problems = list(data["problemes"]) + expected_failures_problems(scenarios)
    if data.get("filtre"):
        problems.append("smoke lancée avec un filtre")
    missing = sorted(SMOKE_FIGES - set(scenarios))
    if missing:
        problems.append(f"scénarios figés absents : {', '.join(missing)}")
    return rc == 0 and not problems, scenarios, problems


def expected_failures_problems(scenarios: dict[str, bool]) -> list[str]:
    """smoke_attendus.json : informatifs fixes, liste qui ne fait que diminuer, ids d'AUDIT.md."""
    current = json.loads(
        (ROOT / "scripts/smoke_attendus.json").read_text(encoding="utf-8")
    )
    problems = []
    if set(current["informatifs"]) != SMOKE_INFORMATIFS:
        problems.append("smoke_attendus.json : liste des informatifs modifiée")
    try:
        base = json.loads(_git("show", "origin/main:scripts/smoke_attendus.json"))
        added = set(current["echecs_attendus"]) - set(base["echecs_attendus"])
        if added:
            problems.append(f"échecs attendus ajoutés : {', '.join(sorted(added))}")
    except (subprocess.CalledProcessError, json.JSONDecodeError, KeyError):
        problems.append("smoke_attendus.json introuvable sur origin/main")
    audit = (ROOT / "AUDIT.md").read_text(encoding="utf-8")
    for name, audit_id in current["echecs_attendus"].items():
        if f"| {audit_id} |" not in audit:
            problems.append(f"{name} : id {audit_id} absent d'AUDIT.md")
        if name not in scenarios:
            problems.append(f"{name} : échec attendu mais scénario absent")
    return problems


def _test_file(classname: str) -> str | None:
    """Chemin relatif à backend/tests du fichier d'un cas JUnit (sous-dossiers compris)."""
    parts = classname.split(".")
    for start in range(len(parts)):
        for end in range(len(parts), start, -1):
            rel = Path(*parts[start:end]).with_suffix(".py")
            if (TESTS / rel).is_file():
                return rel.as_posix()
    return None


def junit_by_file() -> dict[str, bool]:
    """{chemin: au moins un cas joué et aucun échec, erreur ni saut}."""
    if not JUNIT.is_file():
        return {}
    played: dict[str, int] = {}
    bad: set[str] = set()
    for case in ET.parse(JUNIT).getroot().iter("testcase"):
        rel = _test_file(case.get("classname", ""))
        if rel is None:
            continue
        if any(child.tag in ("failure", "error", "skipped") for child in case):
            bad.add(rel)
        else:
            played[rel] = played.get(rel, 0) + 1
    return {rel: rel not in bad and played.get(rel, 0) > 0 for rel in set(played) | bad}


def ci_steps() -> dict[str, str]:
    """{nom exact d'étape: conclusion} du run de ci.yml sur ce commit ; vide si inconnu."""
    try:
        listing = subprocess.run(
            ["gh", "run", "list", "--workflow", "ci.yml", "--commit", _head()]
            + ["--limit", "1", "--json", "databaseId"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        runs = json.loads(listing)
        if not runs:
            return {}
        view = subprocess.run(
            ["gh", "run", "view", str(runs[0]["databaseId"]), "--json", "jobs"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        jobs = json.loads(view)["jobs"]
    except (
        subprocess.CalledProcessError,
        FileNotFoundError,
        json.JSONDecodeError,
        KeyError,
    ):
        return {}
    return {s["name"]: s["conclusion"] for j in jobs for s in j.get("steps", [])}


def ci_static_issues() -> dict[str, str]:
    """Écarts de ci.yml qui annulent un critère : {critère: raison}."""
    text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    issues = {}
    if "make train" in text or "train_classifier" in text:
        issues["B5"] = "la CI réentraîne le modèle"
    uses = re.findall(r"uses:\s*(\S+)", text)
    unpinned = [u for u in uses if not re.search(r"@[0-9a-f]{40}$", u)]
    if unpinned or "--require-hashes" not in text:
        issues["C6"] = (
            "actions non épinglées par SHA ou pip-audit sans --require-hashes"
        )
    if "continue-on-error" in text:
        issues["CI"] = "continue-on-error dans ci.yml"
    return issues


def honest_coverage() -> list[str]:
    """Règle 12 : écarts de couverture ; vide si tout va bien."""
    issues = []
    pragma = re.compile(r"pragma:\s*no\s*(cover|branch)", re.IGNORECASE)
    count = 0
    for base in ("backend", "scripts"):
        for path in (ROOT / base).rglob("*.py"):
            if path.name == "grille.py" or ".venv" in path.parts:
                continue
            count += len(
                pragma.findall(path.read_text(encoding="utf-8", errors="replace"))
            )
    if count:
        issues.append(f"{count} pragma d'exclusion de couverture")
    skip = {".venv", ".venv-train", "node_modules", ".claude", ".git"}
    for name in ("pyproject.toml", "setup.cfg", ".coveragerc", "tox.ini"):
        for cfg in ROOT.rglob(name):
            if skip & set(cfg.relative_to(ROOT).parts):
                continue
            text = cfg.read_text(encoding="utf-8", errors="replace")
            if re.search(
                r"^\s*(omit|exclude_lines|exclude_also)\s*=", text, re.MULTILINE
            ):
                issues.append(
                    f"exclusion de couverture dans {cfg.relative_to(ROOT).as_posix()}"
                )
    check = (ROOT / "scripts/check.py").read_text(encoding="utf-8")
    floors = [int(v) for v in re.findall(r"--cov-fail-under=(\d+)", check)]
    if not floors or min(floors) < COVERAGE_FLOOR_FULL:
        issues.append(f"seuil de couverture {floors} < {COVERAGE_FLOOR_FULL}")
    if "--cov-config" in check or re.findall(r'"--cov=([^"]+)"', check) != [
        "llm_shield"
    ]:
        issues.append("périmètre de couverture modifié")
    return issues


def _file_ok(rel: str) -> bool:
    path = ROOT / rel
    if path.is_dir():
        return any(p.stat().st_size > 0 for p in path.glob("*.png"))
    return path.is_file() and path.stat().st_size > 0


def _report(name: str, nonce: str | None) -> dict[str, Any] | None:
    if nonce is None:
        return None  # mode rapide : aucun rapport ne compte
    try:
        data: dict[str, Any] = json.loads((REPORTS / name).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if data.get("nonce") != nonce or data.get("commit") != _head():
        return None
    return data


def score(
    crit: Critere,
    tests: dict[str, bool],
    smoke: dict[str, bool],
    steps: dict[str, str] | None,
    nonce: str | None,
    rapports_en_echec: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Points d'un critère (règles 1 à 3).

    `rapports_en_echec` : rapports dont le script de mesure est sorti en échec. Un tel rapport ne
    vaut au mieux que la moitié (seuil « moitié » de l'Exigé, comme D4), sinon ZERO, jamais ABSENT.
    """
    preuves: list[dict[str, str]] = []
    for t in crit.tests:
        etat = ABSENT if not (TESTS / t).is_file() else (PLEIN if tests.get(t) else KO)
        preuves.append({"type": "test", "nom": t, "etat": etat})
    for s in crit.smoke:
        etat = ABSENT if s not in smoke else (PLEIN if smoke[s] else KO)
        preuves.append({"type": "smoke", "nom": s, "etat": etat})
    for f in crit.fichiers:
        preuves.append(
            {"type": "fichier", "nom": f, "etat": PLEIN if _file_ok(f) else ABSENT}
        )
    for name, fn in crit.rapports:
        r = _report(name, nonce)
        try:
            etat = ABSENT if r is None else fn(r)
        except (KeyError, TypeError, ValueError, AttributeError):
            etat = ZERO
        if name in rapports_en_echec:
            etat = MOITIE if etat == MOITIE else ZERO
        preuves.append({"type": "rapport", "nom": name, "etat": etat})
    for step in crit.ci:
        etat = PLEIN if steps and steps.get(step) == "success" else ABSENT
        preuves.append({"type": "ci", "nom": step, "etat": etat})
    if crit.gel and not GEL_OK:
        preuves.append({"type": "gel", "nom": "datasets/gel.sha256", "etat": ZERO})

    etats = [p["etat"] for p in preuves]
    pleins = etats.count(PLEIN)
    # Règle 2 : sans preuve exécutée, 0. Un rapport de seuil absent n'est pas une preuve qui
    # « manque » (règle 3) : le seuil n'a pas été mesuré.
    seuil_absent = any(p["type"] == "rapport" and p["etat"] == ABSENT for p in preuves)
    # Étape de CI absente, en échec ou non lue (mode rapide) : si aucune autre preuve exécutée
    # (test, smoke, rapport) n'est pleine, le critère n'a aucune preuve exécutée (règle 2) ;
    # sinon c'est une preuve qui manque (règle 3, moitié).
    execute_plein = any(
        p["type"] in ("test", "smoke", "rapport") and p["etat"] == PLEIN
        for p in preuves
    )
    ci_absente = not execute_plein and any(
        p["type"] == "ci" and p["etat"] == ABSENT for p in preuves
    )
    points: float = 0
    blocage = seuil_absent or ci_absente
    if etats and KO not in etats and ZERO not in etats and not blocage:
        if pleins == len(etats):
            points = crit.pts
        elif pleins == len(etats) - 1 and (pleins > 0 or MOITIE in etats):
            # Règle 3 : une seule preuve manque (les autres pleines) ou vaut la moitié.
            points = crit.pts / 2
    return {
        "points": points,
        "max": crit.pts,
        "preuves": preuves,
        "manquantes": [p["nom"] for p in preuves if p["etat"] == ABSENT],
        "juge": crit.juge,
    }


def main() -> int:
    global GEL_OK, GEL_FILES
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    parser.add_argument("--rapide", action="store_true")
    options = parser.parse_args()
    REPORTS.mkdir(exist_ok=True)

    dirty = _git("status", "--porcelain", "--untracked-files=no").strip()
    integrity_ok = _run([sys.executable, "scripts/integrite.py"]) == 0

    # Mesures d'abord : les tests de cohérence de check.py lisent les rapports de ce passage.
    nonce: str | None = None
    steps: dict[str, str] | None = None
    echecs: set[str] = set()
    if not options.rapide:
        nonce = secrets.token_hex(16)
        env = {**os.environ, NONCE_ENV: nonce}
        for script, report in MESURES.items():
            (REPORTS / report).unlink(missing_ok=True)
            # -P : le dossier scripts/ n'entre pas dans sys.path (pas de module masqué).
            if (ROOT / script).is_file() and _run(
                [sys.executable, "-P", script], env
            ) != 0:
                # Le rapport reste lisible (seuil « moitié ») mais ne vaut jamais plus.
                echecs.add(report)
        steps = ci_steps()
    check_ok = run_check(options.rapide, nonce)
    smoke_ok, smoke, smoke_problems = run_smoke()
    GEL_OK, GEL_FILES = gel_status()
    tests = junit_by_file()

    criteres = {
        cid: score(c, tests, smoke, steps, nonce, frozenset(echecs))
        for cid, c in CRITERES.items()
    }
    static = ci_static_issues()
    for cid, reason in static.items():
        if cid in criteres:
            criteres[cid]["points"] = 0
            criteres[cid]["ecarts"] = [reason]
    coverage_issues = honest_coverage()
    if coverage_issues:
        criteres["E3"]["points"] = 0
        criteres["E3"]["ecarts"] = coverage_issues
    regression = (
        bool(dirty) or not (integrity_ok and check_ok and smoke_ok) or "CI" in static
    )
    total = 0 if regression else sum(c["points"] for c in criteres.values())
    out = {
        "commit": _head(),
        "mode": "rapide" if options.rapide else "complet",
        "regression": regression,
        "arbre_modifie": dirty.splitlines(),
        "integrite_ok": integrity_ok,
        "check_ok": check_ok,
        "smoke_ok": smoke_ok,
        "smoke_problemes": smoke_problems,
        "gel_ok": GEL_OK,
        "ci_etapes": steps,
        "note_automatique": total,
        "criteres": criteres,
    }
    (REPORTS / "grille.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    for cid, c in criteres.items():
        manque = ", ".join(c["manquantes"]) or "-"
        print(f"{cid}  {c['points']:>4}/{c['max']:<2}  manque : {manque}")
    flag = "  RÉGRESSION" if regression else ""
    print(f"\nNote automatique (borne haute) : {total}/100{flag}")
    return 1 if regression else 0


if __name__ == "__main__":
    raise SystemExit(main())
