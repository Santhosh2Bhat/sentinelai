import re
from contextlib import ExitStack
from pathlib import Path

from sentinelai.api import DASHBOARD_CSP, WEB_DIR, load_branch_rollout, with_source_records
from sentinelai.checklist import run_checklist
from sentinelai.records import InputError, parse_log
from sentinelai.policy_replay import REPLAY_ASSETS, load_replays, public_replay_html


LOCAL_ONLY_BLOCK = re.compile(
    r"^[ \t]*<!-- local-only:start -->\n.*?^[ \t]*<!-- local-only:end -->\n",
    re.MULTILINE | re.DOTALL,
)
CHARSET = '  <meta charset="utf-8">'
ASSETS = ("assets/dashboard.css", "assets/dashboard.js")


def public_html() -> str:
    template = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    html, stripped = LOCAL_ONLY_BLOCK.subn("", template)
    if stripped != 3 or "<!-- local-only:" in html:
        raise InputError("The dashboard template must mark the API link and forms as local-only")

    replacements = {
        CHARSET: f'{CHARSET}\n  <meta http-equiv="Content-Security-Policy" content="{DASHBOARD_CSP}">',
        "<body>": '<body data-mode="static">',
        'href="/"': 'href="./"',
        **{f'"/{asset}"': f'"./{asset}"' for asset in ASSETS},
    }
    for original, replacement in replacements.items():
        if html.count(original) != 1:
            raise InputError("The dashboard template must have one copy of each static build marker")
        html = html.replace(original, replacement, 1)
    return html


def build_demo(output: Path) -> None:
    checklist, window, export = load_branch_rollout()
    records = parse_log(export.encode("utf-8"))
    report = with_source_records(run_checklist(checklist, records, window), records)
    files = {
        "index.html": public_html().encode("utf-8"),
        "sample-report.json": (report.model_dump_json(indent=2) + "\n").encode("utf-8"),
        ".nojekyll": b"",
        "investigation.html": public_replay_html(DASHBOARD_CSP).encode("utf-8"),
        "adaptive-replays.json": (load_replays().model_dump_json(indent=2) + "\n").encode("utf-8"),
        **{asset: (WEB_DIR / asset).read_bytes() for asset in ASSETS},
        **{asset: (WEB_DIR / asset).read_bytes() for asset in REPLAY_ASSETS},
    }

    # An exclusive new directory prevents an export from overwriting a site or a symlink.
    output.mkdir()
    with ExitStack() as rollback:
        rollback.callback(output.rmdir)
        assets = output / "assets"
        assets.mkdir()
        rollback.callback(assets.rmdir)
        for name, content in files.items():
            file = output / name
            with file.open("xb") as stream:
                rollback.callback(file.unlink)
                stream.write(content)
        rollback.pop_all()
