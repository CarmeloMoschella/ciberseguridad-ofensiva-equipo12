import argparse
import sys

from src.core import banner
from src.core.banner import AcceptanceDenied, require_acceptance
from src.core.targets import TargetNotAllowed, validate_target
from src.exploit import access, auth, sqli
from src.recon import recon
from src.report import report
from src.scan import scan

EXPLOITS = {m.NAME: m for m in (sqli, auth, access)}

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_BLOCKED = 2
EXIT_PENDING = 3


def build_parser():
    parser = argparse.ArgumentParser(prog="audit", description="Herramienta CLI de auditoria ofensiva - OWASP Web Top 10 (2021)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_recon = sub.add_parser(recon.NAME, help=recon.DESCRIPTION)
    p_recon.add_argument("--target", required=True)

    p_scan = sub.add_parser(scan.NAME, help=scan.DESCRIPTION)
    p_scan.add_argument("--target", required=True)

    sub.add_parser(report.NAME, help=report.DESCRIPTION)

    p_exploit = sub.add_parser("exploit", help="Explotacion controlada")
    exploit_sub = p_exploit.add_subparsers(dest="module", required=True)
    for name, module in EXPLOITS.items():
        p = exploit_sub.add_parser(name, help=module.DESCRIPTION)
        p.add_argument("--target", required=True)
    return parser


def dispatch(args):
    if args.command == report.NAME:
        report.run(args)  # solo lectura local: sin target ni aceptacion
        return EXIT_OK

    try:
        validate_target(args.target)
    except TargetNotAllowed as exc:
        print("[BLOQUEADO] " + str(exc), file=sys.stderr)
        return EXIT_BLOCKED

    if args.command == "exploit":
        try:
            require_acceptance()
        except AcceptanceDenied as exc:
            print("[BLOQUEADO] " + str(exc), file=sys.stderr)
            return EXIT_BLOCKED
        module = EXPLOITS[args.module]
    elif args.command == recon.NAME:
        module = recon
    else:
        module = scan

    try:
        module.run(args.target, args)
    except NotImplementedError:
        print("[PENDIENTE] modulo " + module.NAME + " sin implementar", file=sys.stderr)
        return EXIT_PENDING
    return EXIT_OK


def main(argv=None):
    banner.show_greeting()
    args = build_parser().parse_args(argv)
    return dispatch(args)
