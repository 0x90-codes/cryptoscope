import argparse
import hashlib
import json
import os
import tempfile
import subprocess
from .commands import register
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer

from .inventory import inventory
from .planner import plan, load_catalog
from .adaptive import adaptive
from .contracts import bounded, load_reports, validate
from .policy import evaluate


def render(records):
    template = Path(__file__).with_name('viewer.html').read_text()
    return template.replace('/*DATA*/', json.dumps(records).replace('<', r'\u003c')).encode()


def publish(folder, files):
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as f:
            f.write(content)
        os.replace(f.name, folder / name)


def serve(page, port):
    class Viewer(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != '/' or self.headers.get('Host') != f'127.0.0.1:{port}':
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Frame-Options', 'DENY')
            self.end_headers()
            self.wfile.write(page)

    with HTTPServer(('127.0.0.1', port), Viewer) as server:
        print(f'http://127.0.0.1:{port}/', flush=True)
        server.serve_forever()


def main():
    parser = argparse.ArgumentParser(prog='cryptoscope')
    commands = parser.add_subparsers(dest='action', required=True)
    scan = commands.add_parser('scan')
    scan.add_argument('target', type=Path)
    scan.add_argument('--profile', type=Path)
    scan.add_argument('--out', type=Path, required=True)
    scan.add_argument('--strict', action='store_true')
    report = commands.add_parser('report')
    report.add_argument('inputs', type=Path, nargs='+')
    report.add_argument('--out', type=Path, required=True)
    viewer = commands.add_parser('serve')
    viewer.add_argument('inputs', type=Path, nargs='+')
    viewer.add_argument('--port', type=int, choices=range(1024, 65536), metavar='PORT', default=8765)
    commands.add_parser('selftest')
    planner = commands.add_parser('plan', help='Select minimum-cost build evidence')
    planner.add_argument('catalog', type=Path)
    policy = commands.add_parser('adapt', help='Minimize worst-case collection cost')
    policy.add_argument('catalog', type=Path)
    policy.add_argument('--failures', type=int, choices=(0,1), default=0)
    register(commands)
    args = parser.parse_args()
    try:
        if hasattr(args, 'run'):
            result = args.run(args)
            print(json.dumps(result, indent=2))
            return int(bool(result.get('conflicts')))
        if args.action == 'adapt':
            result = adaptive(load_catalog(args.catalog), args.failures)
            print(json.dumps(result, indent=2))
            return int(result['status'] != 'optimal')
        if args.action == 'plan':
            result = plan(load_catalog(args.catalog))
            print(json.dumps(result, indent=2))
            return 1 if result['status'] in ('partial', 'inconsistent') or not result['minimum_proven'] else 0
        if args.action == 'selftest':
            result = hashlib.sha256(b'abc').hexdigest()
            if result != 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad':
                raise ValueError('SHA-256 self-test failed')
            print('Host SHA-256 known-answer test passed')
            return 0
        if args.action == 'scan':
            record = inventory(args.target)
            raw = bounded(args.profile, 65536) if args.profile else None
            record.update(schema=1, **evaluate(raw, record['sha256']))
            validate(record)
            files = {'findings.json': json.dumps(record, indent=2).encode(),
                     'index.html': render([record])}
            if any((args.out / name).resolve() in [p.resolve() for p in (args.target, args.profile) if p]
                   for name in files):
                raise ValueError('Output would replace input')
            publish(args.out, files)
            print(record['sha256'])
            return int(args.strict and any(c['state'] != 'match' for c in record['checks']))
        records = load_reports(args.inputs)
        page = render(records)
        if args.action == 'serve':
            serve(page, args.port)
        else:
            if any(args.out.resolve() == p.resolve() for p in args.inputs):
                raise ValueError('Output would replace report input')
            publish(args.out.parent, {args.out.name: page})
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired) as error:
        parser.error(str(error))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
