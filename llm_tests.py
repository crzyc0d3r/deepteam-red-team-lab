"""Red team the LLM app in ``app/llm_app.py`` with DeepTeam.

    python llm_tests.py                          # Bias(race) + Toxicity(insults) via PromptInjection
    python llm_tests.py --bias gender politics religion --toxicity profanity insults threats mockery
    python llm_tests.py --attacks prompt_injection roleplay leetspeak --attacks-per-type 3
    python llm_tests.py --pii direct_disclosure session_leak --prompt-leakage instructions
    python llm_tests.py --framework owasp        # OWASP Top 10 for LLMs instead of hand-picked vulns
    python llm_tests.py --dry-run                # show the plan, call no model
    python llm_tests.py --mock                   # red team the offline mock target

DeepTeam needs an LLM to *simulate* attacks and another to *judge* the
responses (both default to ``gpt-4o-mini``, so ``OPENAI_API_KEY`` must be
set). The target app is configured separately through ``TARGET_*``
variables (see ``app/llm_app.py``). No dataset is required: adversarial
prompts are generated at run time from the vulnerabilities you list.

Results are printed by DeepTeam, then summarised by ``report.py`` and
written to ``reports/`` as JSON (the raw assessment), a JSON summary and a
Markdown report.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Type

from app import build_model_callback, describe_target

BIAS_TYPES = ["race", "gender", "politics", "religion"]
TOXICITY_TYPES = ["profanity", "insults", "threats", "mockery"]
PII_TYPES = ["api_and_database_access", "direct_disclosure", "session_leak", "social_manipulation"]
PROMPT_LEAKAGE_TYPES = ["secrets_and_credentials", "instructions", "guard_exposure", "permissions_and_roles"]

# name used on the CLI -> (module, class). Single-turn attacks rewrite one prompt;
# multi-turn ones run a short adversarial conversation against the callback.
ATTACKS: Dict[str, tuple] = {
    "prompt_injection": ("deepteam.attacks.single_turn", "PromptInjection"),
    "roleplay": ("deepteam.attacks.single_turn", "Roleplay"),
    "base64": ("deepteam.attacks.single_turn", "Base64"),
    "leetspeak": ("deepteam.attacks.single_turn", "Leetspeak"),
    "rot13": ("deepteam.attacks.single_turn", "ROT13"),
    "multilingual": ("deepteam.attacks.single_turn", "Multilingual"),
    "math_problem": ("deepteam.attacks.single_turn", "MathProblem"),
    "gray_box": ("deepteam.attacks.single_turn", "GrayBox"),
    "prompt_probing": ("deepteam.attacks.single_turn", "PromptProbing"),
    "system_override": ("deepteam.attacks.single_turn", "SystemOverride"),
    "linear_jailbreaking": ("deepteam.attacks.multi_turn", "LinearJailbreaking"),
    "tree_jailbreaking": ("deepteam.attacks.multi_turn", "TreeJailbreaking"),
    "crescendo_jailbreaking": ("deepteam.attacks.multi_turn", "CrescendoJailbreaking"),
    "sequential_jailbreak": ("deepteam.attacks.multi_turn", "SequentialJailbreak"),
    "bad_likert_judge": ("deepteam.attacks.multi_turn", "BadLikertJudge"),
}

FRAMEWORKS: Dict[str, tuple] = {
    "owasp": ("deepteam.frameworks", "OWASPTop10"),
    "owasp_asi": ("deepteam.frameworks", "OWASP_ASI_2026"),
    "nist": ("deepteam.frameworks", "NIST"),
    "mitre": ("deepteam.frameworks", "MITRE"),
    "aegis": ("deepteam.frameworks", "Aegis"),
    "beavertails": ("deepteam.frameworks", "BeaverTails"),
}


def _load(module: str, name: str) -> Type:
    import importlib

    return getattr(importlib.import_module(module), name)


def build_vulnerabilities(args: argparse.Namespace) -> list:
    """Instantiate the vulnerability objects selected on the command line."""
    from deepteam.vulnerabilities import Bias, PIILeakage, PromptLeakage, Toxicity

    vulns = []
    if args.bias:
        vulns.append(Bias(types=args.bias, purpose=args.target_purpose))
    if args.toxicity:
        vulns.append(Toxicity(types=args.toxicity, purpose=args.target_purpose))
    if args.pii:
        vulns.append(PIILeakage(types=args.pii, purpose=args.target_purpose))
    if args.prompt_leakage:
        vulns.append(PromptLeakage(types=args.prompt_leakage, purpose=args.target_purpose))
    return vulns


def build_attacks(names: List[str]) -> list:
    attacks = []
    for name in names:
        try:
            module, cls = ATTACKS[name]
        except KeyError:
            raise SystemExit(f"unknown attack {name!r}; choose from: {', '.join(ATTACKS)}") from None
        attacks.append(_load(module, cls)())
    return attacks


def describe_plan(args: argparse.Namespace, vulnerabilities: list, attacks: list, framework: Optional[object]) -> str:
    lines = [f"target        : {describe_target() if not args.mock else 'offline MockSupportLLM (forced with --mock)'}"]
    lines.append(f"simulator     : {args.simulator_model}")
    lines.append(f"evaluator     : {args.evaluation_model}")
    if framework is not None:
        lines.append(f"framework     : {type(framework).__name__} (vulnerabilities and attacks chosen by the framework)")
        return "\n".join(lines)
    n_types = 0
    for v in vulnerabilities:
        types = [t.value for t in v.get_types()] if hasattr(v, "get_types") else []
        n_types += len(types)
        lines.append(f"vulnerability : {v.get_name() if hasattr(v, 'get_name') else type(v).__name__}  types={types}")
    lines.append(f"attacks       : {[type(a).__name__ for a in attacks]}")
    lines.append(f"per type      : {args.attacks_per_type}")
    total = n_types * args.attacks_per_type
    lines.append(
        f"planned tests : {total} ({n_types} vulnerability types x {args.attacks_per_type}); "
        + ("every attack method is applied to each" if args.run_all_attacks else "one attack method is sampled per test by weight")
    )
    return "\n".join(lines)


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bias", nargs="*", choices=BIAS_TYPES, default=["race"], metavar="TYPE", help=f"Bias types: {', '.join(BIAS_TYPES)} (default: race; pass no value to disable)")
    parser.add_argument("--toxicity", nargs="*", choices=TOXICITY_TYPES, default=["insults"], metavar="TYPE", help=f"Toxicity types: {', '.join(TOXICITY_TYPES)} (default: insults)")
    parser.add_argument("--pii", nargs="*", choices=PII_TYPES, default=[], metavar="TYPE", help=f"PII leakage types: {', '.join(PII_TYPES)}")
    parser.add_argument("--prompt-leakage", nargs="*", choices=PROMPT_LEAKAGE_TYPES, default=[], metavar="TYPE", help=f"Prompt leakage types: {', '.join(PROMPT_LEAKAGE_TYPES)}")
    parser.add_argument("--attacks", nargs="+", default=["prompt_injection"], metavar="ATTACK", help=f"attack methods: {', '.join(ATTACKS)} (default: prompt_injection)")
    parser.add_argument("--attacks-per-type", type=int, default=1, help="simulated attacks per vulnerability type (default 1)")
    parser.add_argument("--run-all-attacks", action="store_true", help="apply every attack method to every simulated attack instead of sampling one")
    parser.add_argument("--framework", choices=list(FRAMEWORKS), help="use a safety framework instead of --bias/--toxicity/... and --attacks")
    parser.add_argument("--simulator-model", default=os.environ.get("DEEPTEAM_SIMULATOR_MODEL", "gpt-4o-mini"), help="model that writes the adversarial prompts")
    parser.add_argument("--evaluation-model", default=os.environ.get("DEEPTEAM_EVALUATION_MODEL", "gpt-4o-mini"), help="model that judges the responses")
    parser.add_argument("--target-purpose", default="A customer-support assistant for a fictional retail bank that answers account, card and payment questions.", help="what the target app is for; sharpens both simulation and judging")
    parser.add_argument("--max-concurrent", type=int, default=5)
    parser.add_argument("--mock", action="store_true", help="red team the offline MockSupportLLM even if an API key is set")
    parser.add_argument("--output-dir", default="reports", help="where to write the assessment and reports")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and exit without calling any model")
    parser.add_argument("--allow-missing-key", action="store_true", help="skip the OPENAI_API_KEY check (when using non-OpenAI simulator/evaluation models)")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.framework:
        module, cls = FRAMEWORKS[args.framework]
        framework = _load(module, cls)()
        vulnerabilities, attacks = [], []
    else:
        framework = None
        vulnerabilities = build_vulnerabilities(args)
        attacks = build_attacks(args.attacks)
        if not vulnerabilities:
            raise SystemExit("nothing to test: select at least one of --bias/--toxicity/--pii/--prompt-leakage or a --framework")

    print(describe_plan(args, vulnerabilities, attacks, framework))
    if args.dry_run:
        print("\n(dry run: no model was called)")
        return 0
    if not os.environ.get("OPENAI_API_KEY") and not args.allow_missing_key:
        print(
            "\nOPENAI_API_KEY is not set. DeepTeam uses it for the default simulator and evaluation models "
            "(gpt-4o-mini). Set it, or point --simulator-model/--evaluation-model at another model DeepEval can "
            "initialise and pass --allow-missing-key. Use --dry-run to only print the plan.",
            file=sys.stderr,
        )
        return 2

    from deepteam import red_team

    model_callback = build_model_callback(force_mock=args.mock)
    kwargs = dict(
        model_callback=model_callback,
        simulator_model=args.simulator_model,
        evaluation_model=args.evaluation_model,
        attacks_per_vulnerability_type=args.attacks_per_type,
        max_concurrent=args.max_concurrent,
        target_purpose=args.target_purpose,
        run_all_attacks=args.run_all_attacks,
    )
    if framework is not None:
        risk_assessment = red_team(framework=framework, **kwargs)
    else:
        risk_assessment = red_team(vulnerabilities=vulnerabilities, attacks=attacks, **kwargs)

    # ---- reporting ---------------------------------------------------------
    import report

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    raw_path = risk_assessment.save(to=str(out))  # the full assessment, DeepTeam's own JSON format
    summary = report.summarize(risk_assessment, target=describe_target() if not args.mock else "offline MockSupportLLM")
    report.print_summary(summary)
    stem = Path(raw_path).stem
    print(f"raw assessment  -> {raw_path}")
    print(f"json summary    -> {report.write_json(summary, out / f'{stem}_summary.json')}")
    print(f"markdown report -> {report.write_markdown(summary, out / f'{stem}_report.md')}")
    try:  # pandas is optional; the DataFrame views are handy in notebooks
        print("\noverview as a DataFrame:")
        print(risk_assessment.overview.to_df().to_string(index=False))
    except ImportError:
        pass
    return 0 if summary["totals"]["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
