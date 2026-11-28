"""``pqtrace`` command-line interface (fully offline)."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from .util import PQTraceError, read_json, write_bytes, write_json


def _pw(args, prompt="Keystore passphrase: ") -> str:
    if getattr(args, "passphrase", None):
        return args.passphrase
    if os.environ.get("PQTRACE_PASSPHRASE"):
        return os.environ["PQTRACE_PASSPHRASE"]
    return getpass.getpass(prompt)


def _org(args):
    from .workflow.org import Org

    return Org(args.dir)


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


# ------------------------------------------------------------------ commands
def cmd_selftest(args):
    from .crypto.pqc import self_test

    _print({"pqc_self_test": self_test(), "backend": "OpenSSL (via pyca/cryptography), FIPS 203 / FIPS 204"})


def cmd_init(args):
    from .workflow.org import provision

    pw = _pw(args, "Passphrase for all generated keystores: ")
    org = provision(args.dir, pw, validators=args.validators, senders=args.senders.split(","),
                    recipients=args.recipients.split(","), investigators=args.investigators.split(","),
                    host=args.host, base_port=args.base_port)
    print(f"Organisation provisioned in {args.dir}")
    print(f"  chain id         : {org['chain_id']}")
    print(f"  genesis hash     : {org['genesis_hash']}")
    print(f"  root CA (pin it) : {org['root_fp']}")
    for v, c in org["validators"].items():
        print(f"  {v:<16} : {c['url']}")
    print("Move ca/root.key to offline storage once identities are issued.")


def cmd_node(args):
    from .workflow.cluster import run_http_node
    from .workflow.org import Org

    logging.basicConfig(level=logging.INFO, format=f"%(asctime)s [{args.id}] %(levelname)s %(message)s")
    node, srv = run_http_node(Org(args.dir), args.id, _pw(args), args.host, args.port)
    logging.info("validator %s serving on %s:%s (height %d)", args.id, *srv.server_address, node.height)
    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
    try:
        while not stop["flag"]:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    srv.shutdown()
    node.stop()


def cmd_up(args):
    org = _org(args)
    env = dict(os.environ)
    env["PQTRACE_PASSPHRASE"] = _pw(args)
    for vid in org.cfg["validators"]:
        d = org.dir / "nodes" / vid
        pidf = d / "node.pid"
        if pidf.exists() and _alive(int(pidf.read_text())):
            print(f"{vid} already running")
            continue
        log = open(d / "node.log", "ab")
        p = subprocess.Popen([sys.executable, "-m", "pqtrace", "node", "--dir", str(org.dir), "--id", vid],
                             stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        pidf.write_text(str(p.pid))
    deadline = time.time() + 30
    while time.time() < deadline:
        st = org.client.status_all()
        if all("error" not in s for s in st.values()):
            for v, s in st.items():
                print(f"{v}: up, height {s['height']}")
            return
        time.sleep(0.3)
    raise PQTraceError("validators did not come up; see nodes/*/node.log")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def cmd_down(args):
    org = _org(args)
    for vid in org.cfg["validators"]:
        pidf = org.dir / "nodes" / vid / "node.pid"
        if pidf.exists():
            pid = int(pidf.read_text())
            if _alive(pid):
                os.kill(pid, signal.SIGTERM)
                print(f"stopped {vid} (pid {pid})")
            pidf.unlink()


def cmd_status(args):
    _print(_org(args).client.status_all())


def cmd_encrypt(args):
    from .workflow.envelope import encrypt_document

    org = _org(args)
    data = Path(args.infile).read_bytes()
    env, info = encrypt_document(org, org.identity(args.as_, _pw(args)), data, args.to.split(","), args.infile,
                                 label=args.label or "")
    write_bytes(args.out, env)
    print(f"Encrypted {args.infile} -> {args.out} ({len(env)} bytes, doc {info['doc_id'][:12]}, "
          f"registered at block {info['height']})")
    if args.json:
        _print(info)


def cmd_decrypt(args):
    from .workflow.recipient import decrypt_document

    org = _org(args)
    out, meta = decrypt_document(org, org.identity(args.as_, _pw(args)), Path(args.infile).read_bytes())
    write_bytes(args.out, out)
    print(f"Decrypted to {args.out}: signed decryption record committed at block {meta['record_height']}, "
          f"fingerprinted copy committed at block {meta['receipt_height']}")
    if args.json:
        _print(meta)


def cmd_trace(args):
    from .forensics.trace import trace_leak

    org = _org(args)
    inv = org.identity(args.as_, _pw(args)) if args.as_ else None
    leaked = Path(args.leaked).read_bytes()
    ev = trace_leak(org, inv, leaked, os.path.basename(args.leaked))
    if args.out:
        write_json(args.out, ev)
    if ev["verdict"] == "ATTRIBUTED":
        a = ev["attribution"]
        print(f"ATTRIBUTED: leaked copy was decrypted by {a['recipient']!r}")
        print(f"  document  : {a['doc_id']} ({a['document_label']}) sent by {a['sender']}")
        print(f"  session   : {a['session_id']}  requested {a['decryption_requested_at']}")
        print(f"  ledger    : block {a['committed_at_block']} at {a['committed_block_time']}")
        print(f"  watermark : {ev['watermark'].get('wm_id')} via {ev['watermark'].get('engine')}"
              f"{' (byte-exact copy)' if ev['exact_copy_match'] else ''}")
        if args.out:
            print(f"  evidence  : {args.out}  (verify with `pqtrace verify --evidence {args.out} --root-fp ...`)")
    else:
        print(f"UNATTRIBUTED: {ev['explanation']}")
        sys.exit(2)


def cmd_verify(args):
    from .forensics.trace import verify_evidence

    bundle = read_json(args.evidence)
    root_fp = args.root_fp or (read_json(Path(args.dir) / "org.json")["root_fp"] if args.dir else None)
    if not root_fp:
        raise PQTraceError("pin the root CA with --root-fp (or --dir)")
    leaked = Path(args.leaked).read_bytes() if args.leaked else None
    key = None
    if args.watermark_key:
        key = bytes.fromhex(Path(args.watermark_key).read_text().strip())
    rep = verify_evidence(bundle, root_fp, leaked, key)
    for c in rep["checks"]:
        print(f"  {'PASS' if c['ok'] else 'FAIL'}  {c['check']}" + (f"  [{c['detail']}]" if c["detail"] else ""))
    print(("VALID" if rep["valid"] else "INVALID") + f": attribution to {rep['recipient']!r} for document {rep['doc_id']}")
    sys.exit(0 if rep["valid"] else 1)


def cmd_audit(args):
    org = _org(args)
    reports, problems = {}, 0
    for vid, peer in org.peers.items():
        try:
            reports[vid] = peer.call("audit", {}, timeout=30)
        except Exception as e:
            reports[vid] = {"ok": False, "errors": [{"error": f"unreachable: {e}"}]}
    tips = {}
    for vid, r in reports.items():
        flag = "OK " if r.get("ok") else "BAD"
        problems += 0 if r.get("ok") else 1
        print(f"[{flag}] {vid}: disk height {r.get('disk_height')} tip {str(r.get('disk_tip'))[:16]} "
              f"served height {r.get('served_height')}")
        for e in r.get("errors", []):
            print(f"       ! {e}")
        for a in r.get("alarms", []):
            print(f"       alarm: {a}")
        if r.get("served_height"):
            tips.setdefault((r["served_height"], r["served_tip"]), []).append(vid)
    if len({h for h, _ in tips}) == 1 and len(tips) > 1:
        print("! validators disagree on the block hash at the same height (equivocation)")
        problems += 1
    common = min((h for h, _ in tips), default=0)
    if common:
        hashes = {}
        for vid, peer in org.peers.items():
            try:
                hashes[vid] = peer.call("get_header_hash", {"height": common}, timeout=5)["block_hash"]
            except Exception:
                pass
        if len(set(hashes.values())) > 1:
            print(f"! divergent block hashes at height {common}: {hashes}")
            problems += 1
        else:
            print(f"Cross-validator check: {len(hashes)} validators agree on block {common} = {next(iter(hashes.values()))[:16]}")
    sys.exit(1 if problems else 0)


def cmd_repair(args):
    _print(_org(args).peers[args.id].call("repair", {}, timeout=60))


def cmd_issue(args):
    from .crypto.keystore import Identity
    from .identity.pki import cert_fp, issue_cert
    from .ledger.tx import make_tx

    org = _org(args)
    pw = _pw(args)
    ca = Identity.load(org.dir / "ca" / "root.key", args.ca_passphrase or pw)
    ident = Identity.generate(args.subject)
    cert = issue_cert(ca, org.root, ident, args.roles.split(","))
    ident.save(org.dir / "identities" / args.subject / "identity.key", pw)
    write_json(org.dir / "identities" / args.subject / "cert.json", cert)
    res = org.client.submit_and_wait(make_tx(ident, cert_fp(cert), "CERT_REGISTER", {"cert": cert}, org.cfg["chain_id"]))
    print(f"Issued {args.subject} ({args.roles}); certificate registered at block {res['proof']['height']}")


def cmd_revoke(args):
    from .crypto.keystore import Identity
    from .identity.pki import cert_fp
    from .ledger.tx import make_tx
    from .util import now_iso

    org = _org(args)
    ca = Identity.load(org.dir / "ca" / "root.key", args.ca_passphrase or _pw(args))
    cert = org.cert(args.subject)
    body = {"fp": cert_fp(cert), "subject": args.subject, "reason": args.reason, "revoked_at": now_iso()}
    res = org.client.submit_and_wait(make_tx(ca, cert_fp(org.root), "CERT_REVOKE", body, org.cfg["chain_id"]))
    print(f"Revoked {args.subject} at block {res['proof']['height']}")


def cmd_ledger(args):
    org = _org(args)
    state, blocks, prov = org.client.fetch_verified_chain()
    print(f"Chain {org.cfg['chain_id']}: {len(blocks)} blocks, fully re-verified locally from {prov['source']}")
    for it in blocks:
        h = it["block"]["header"]
        print(f"#{h['height']:<4} {h['timestamp']}  proposer={h['proposer']:<12} round={h['round']} "
              f"qc={len(it['qc']['sigs'])}/{len(org.genesis['validators'])}")
        for tx in it["block"]["txs"]:
            b = tx["body"]
            desc = {
                "DOC_REGISTER": lambda: f"doc {b['doc_id'][:12]} '{b.get('label', '')}' -> {', '.join(b['recipients'])}",
                "DECRYPT_RECORD": lambda: f"{tx['signer']} opened doc {b['doc_id'][:12]} session {b['session_id'][:12]} ({b['wm_scheme']})",
                "DECRYPT_RECEIPT": lambda: f"{tx['signer']} received copy sha3 {b['output_sha3'][:16]}",
                "CERT_REGISTER": lambda: f"certificate for {b['cert']['subject']} {b['cert']['roles']}",
                "CERT_REVOKE": lambda: f"revoked {b['subject']} ({b['reason']})",
            }[tx["type"]]()
            print(f"        {tx['type']:<16} {desc}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="pqtrace", description="Post-quantum forensic attribution for encrypted document distribution")
    ap.add_argument("--passphrase", help="keystore passphrase (or env PQTRACE_PASSPHRASE)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def p(name, fn, help_):
        sp = sub.add_parser(name, help=help_)
        sp.set_defaults(fn=fn)
        sp.add_argument("--passphrase", help=argparse.SUPPRESS)
        return sp

    p("selftest", cmd_selftest, "run PQC power-on self tests")
    sp = p("init", cmd_init, "provision an organisation (CA, validators, identities, genesis)")
    sp.add_argument("--dir", required=True)
    sp.add_argument("--validators", type=int, default=4)
    sp.add_argument("--senders", default="hq-sender")
    sp.add_argument("--recipients", default="alice,bob,carol,dave,erin")
    sp.add_argument("--investigators", default="investigator")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--base-port", type=int, default=7101)
    sp = p("node", cmd_node, "run one validator node (foreground)")
    sp.add_argument("--dir", required=True)
    sp.add_argument("--id", required=True)
    sp.add_argument("--host")
    sp.add_argument("--port", type=int)
    for name, fn, h in (("up", cmd_up, "start all validators locally"), ("down", cmd_down, "stop local validators"),
                        ("status", cmd_status, "validator status"), ("audit", cmd_audit, "tamper audit of every validator"),
                        ("ledger", cmd_ledger, "download, verify and list the ledger")):
        p(name, fn, h).add_argument("--dir", required=True)
    sp = p("repair", cmd_repair, "quarantine a validator's invalid data and resync it from the quorum")
    sp.add_argument("--dir", required=True)
    sp.add_argument("--id", required=True)
    sp = p("encrypt", cmd_encrypt, "encrypt once for many recipients and register on the ledger")
    sp.add_argument("--dir", required=True)
    sp.add_argument("--as", dest="as_", required=True)
    sp.add_argument("--to", required=True, help="comma-separated recipients")
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--label")
    sp.add_argument("--json", action="store_true", help="print full JSON details")
    sp = p("decrypt", cmd_decrypt, "ledger-gated decryption producing a fingerprinted copy")
    sp.add_argument("--dir", required=True)
    sp.add_argument("--as", dest="as_", required=True)
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--json", action="store_true", help="print full JSON details")
    sp = p("trace", cmd_trace, "attribute a leaked copy and produce signed evidence")
    sp.add_argument("--dir", required=True)
    sp.add_argument("--as", dest="as_", help="investigator identity that signs the evidence")
    sp.add_argument("--leaked", required=True)
    sp.add_argument("--out")
    sp = p("verify", cmd_verify, "verify an evidence bundle offline")
    sp.add_argument("--evidence", required=True)
    sp.add_argument("--root-fp")
    sp.add_argument("--dir")
    sp.add_argument("--leaked")
    sp.add_argument("--watermark-key")
    sp = p("issue", cmd_issue, "issue a new identity and register its certificate")
    sp.add_argument("--dir", required=True)
    sp.add_argument("--subject", required=True)
    sp.add_argument("--roles", default="recipient")
    sp.add_argument("--ca-passphrase")
    sp = p("revoke", cmd_revoke, "revoke a certificate (root CA)")
    sp.add_argument("--dir", required=True)
    sp.add_argument("--subject", required=True)
    sp.add_argument("--reason", default="unspecified")
    sp.add_argument("--ca-passphrase")
    args = ap.parse_args(argv)
    try:
        args.fn(args)
    except PQTraceError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
