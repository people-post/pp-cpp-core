#!/usr/bin/env python3
"""Write the fuzz targets' seeds made from pp-specs' vectors (docs/FUZZ.md; pp-specs cpp-source-layout CS027).

    python3 scripts/fuzz/make_seeds.py <pp-specs vectors dir>

The vectors dir is the pinned tag's (`<build>/_deps/pp_specs-src/vectors` after a configure with the tests on). Each
target's seeds are under `src/core/<module>/tests/fuzz/<kind>/`; this script owns the files named `vec-*` there, removes
them and writes them again, the same bytes every time. Every other file is a seed written by hand or an input kept
after a fault, and stays.
"""

import base64
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def dump(value):
    """JSON as the targets read it: compact, keys in the vectors' order."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def name_of(text):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", text)[:80]


def typed_blob(vectors):
    kinds = {"signature-public-key": 1, "signature-secret-key": 2, "signature": 3, "kem-public-key": 4,
             "kem-private-key": 5, "kem-ciphertext": 6, "aead-sealed": 7}
    alg = json.loads((vectors / "alg_id_vectors.json").read_text())
    for i, blob in enumerate(alg["blobs"]):
        kind = kinds.get(blob["blob_kind"])
        if kind is None:
            continue
        yield f"alg_id-{i}-{name_of(blob['blob_kind'])}", bytes([kind - 1]) + bytes.fromhex(blob["blob_hex"])


def kem_binding(vectors):
    kem = json.loads((vectors / "kem_binding_vectors.json").read_text())
    for case in kem["receive"]:
        yield f"kem_binding-{name_of(case['name'])}", dump(case)


def relay_certificate(vectors):
    for file in ("relay_certificate_vectors.json", "relay_certificate_v2_vectors.json"):
        data = json.loads((vectors / file).read_text())
        for case in data["cases"]:
            if "certificate_b64" in case:
                yield f"{file.split('_vectors')[0]}-{name_of(case['name'])}", base64.b64decode(case["certificate_b64"])


def node_relay_records(vectors):
    data = json.loads((vectors / "node_relay_vectors.json").read_text())
    side = {
        "relay_id": data["relay_id"],
        "owner": data["relay_owner"],
        "owner_key_b64": data["keys"]["provider"]["typed_public_key_b64"],
        "now_ms": data["now_ms"],
    }
    for case in data["invites"]["cases"]:
        invite = case.get("invite")
        if isinstance(invite, dict):
            frame = {"kind": "invite", **side, "invitee": invite.get("invitee_account_id", ""), "record": invite}
            yield f"invite-{name_of(case['name'])}", dump(frame)
    offers = data["offers"]
    for group in ("records", "unreadable", "offer_set"):
        for case in offers[group]:
            offer = case.get("offer")
            if isinstance(offer, dict):
                yield f"offer-{group}-{name_of(case['name'])}", dump({"kind": "offer", **side, "record": offer})
    ends = data["end_notices"]
    for case in ends["end_set"]:
        frame = {"kind": "end", **side, "grace_s": ends["grace_s"], "record": case["notice"]}
        if isinstance(case.get("held"), dict):
            frame["held"] = case["held"]
        yield f"end-{name_of(case['name'])}", dump(frame)


def provider_receipt(vectors):
    data = json.loads((vectors / "provider_receipt_vectors.json").read_text())
    card = data["cards"]["provider"]
    owned = data["certificates"]["owned"]
    for case in data["cases"]:
        frame = {
            "provider": card["account_id"],
            "signing_key_b64": card["signing_public_key_b64"],
            "owned_relays": [data["relay_id"]],
            "now_ms": case["now_ms"],
        }
        for key in ("receipt", "revoke"):
            if isinstance(case.get(key), dict):
                frame[key] = case[key]
                frame["signer"] = case[key].get("signer", "")
        if frame.get("signer", "").startswith("relay:"):
            # A relay signed it: the relay's certificate, ~10 KB, only where it is needed.
            frame["certificate_relay_id"] = data["relay_id"]
            frame["certificate_b64"] = owned["certificate_b64"]
        yield f"provider_receipt-{name_of(case['name'])}", dump(frame)


def account_card(vectors):
    data = json.loads((vectors / "account_card_vectors.json").read_text())
    for case in data["cards"]:
        yield f"account_card-{name_of(case['name'])}", dump(case["card"])
    yield "key_card", dump(data["key_card"]["key_card"])


def account_card_messages(vectors):
    data = json.loads((vectors / "account_card_vectors.json").read_text())
    peers = json.loads((vectors / "peer_request_vectors.json").read_text())
    key_card = data["key_card"]["key_card"]
    card = data["cards"][0]["card"]
    # The shapes EncodeAccountCardRequest / EncodeAccountCardReply write (the signature is not checked by the reader).
    yield "request", dump({"op": "get_card", "account_id": card["account_id"], "auth": {
        "auth_version": peers["auth_version"], "requester_account_id": key_card["account_id"],
        "requester_peer_id": "QmV9s9yvLL12P1eTxDfYX2tcjtYd4kMHY3i5mgm5jDz5mc", "timestamp_ms": peers["timestamp_ms"],
        "signature": "", "requester_keys": key_card}})
    yield "reply-card", dump({"card": card})
    yield "reply-key_card", dump({"key_card": key_card})
    yield "reply-refused", dump({"ok": False, "code": "update_needed"})


def relay_grant(vectors):
    data = json.loads((vectors / "relay_grant_vectors.json").read_text())
    for case in data["fixtures"]:
        grant = case["grant"]
        if not isinstance(grant, dict):
            continue
        frame = {
            "recipient_account_id": grant.get("recipient_account_id", ""),
            "sender_account_id": grant.get("sender_account_id", ""),
            "recipient_public_key_b64": data["recipient_public_key_b64"],
            "now_ms": grant.get("issued_at", 0) + 86400000 if isinstance(grant.get("issued_at"), int) else 0,
            "grant": grant,
        }
        yield f"relay_grant-{name_of(case['name'])}", dump(frame)


def relay_identity(vectors):
    for file in ("relay_certificate_vectors.json", "relay_certificate_v2_vectors.json"):
        data = json.loads((vectors / file).read_text())
        for case in data["cases"]:
            relay_id = case.get("pinned_relay_id", data.get("relay_id"))
            if "certificate_b64" in case and relay_id:
                answer = {"schema_version": 2, "relay_id": relay_id, "certificate_b64": case["certificate_b64"]}
                yield f"{file.split('_vectors')[0]}-{name_of(case['name'])}", dump(answer)


def relay_link(vectors):
    data = json.loads((vectors / "relay_link_vectors.json").read_text())
    for group in ("links", "claim_codes"):
        for case in data[group]:
            if isinstance(case.get("text"), str):
                yield f"{group}-{name_of(case['name'])}", case["text"].encode()


def blob_id(vectors):
    store = json.loads((vectors / "node_relay_vectors.json").read_text())["store"]
    for case in store["blob_ids"]:
        yield f"id-{name_of(case['name'])}", case["id"].encode()
        yield f"raw-{name_of(case['name'])}", bytes.fromhex(case["id_hex"])
    proofs = store["proofs"]
    for case in proofs["cases"]:
        yield f"proof-{case['index']}", "\n".join([proofs["id"], *case["path"]]).encode()
    for case in store["refused_proofs"]:
        yield f"refused-{name_of(case['name'])}", "\n".join(case["path"]).encode()


def relay_answers(vectors):
    data = json.loads((vectors / "node_relay_vectors.json").read_text())
    side = {
        "relay_id": data["relay_id"],
        "owner": data["relay_owner"],
        "owner_key_b64": data["keys"]["provider"]["typed_public_key_b64"],
    }
    offers = [case["offer"] for case in data["offers"]["records"] if isinstance(case.get("offer"), dict)]
    yield "offers", dump({**side, "answer": {"schema_version": 1, "offers": offers[:2]}})
    yield "offers-repeated_who", dump({**side, "answer": {"schema_version": 1, "offers": offers}})
    for case in data["offers"].get("answers", []):
        yield f"offers_answer-{name_of(case['name'])}", dump({**side, "answer": case["answer"]})
    ends = data["end_notices"]["end_set"]
    yield "offers-with_end_and_limits", dump({**side, "answer": {
        "schema_version": 1, "offers": offers[:1], "payment_networks": ["pp-testnet"],
        "limits": {"retention_days": 7, "max_records": 1000, "max_bytes": 16777216, "grace_s": 2592000},
        "end": ends[0]["notice"]}})
    for case in data["quotes"]:
        if isinstance(case.get("quote"), dict):
            yield f"quote-{name_of(case['name'])}", dump({**side, "answer": case["quote"]})


def account_locker_record(vectors):
    data = json.loads((vectors / "account_locker_vectors.json").read_text())
    for case in data["fixtures"]:
        if isinstance(case.get("record"), dict):
            yield f"account_locker-{name_of(case['name'])}", dump(case["record"])


def card_ext(vectors):
    data = json.loads((vectors / "node_relay_vectors.json").read_text())
    for case in data["device_features"]["cards"]:
        yield f"device_features-{name_of(case['name'])}", bytes([case["device_count"]]) + bytes.fromhex(case["ext_hex"])


def link_reply(vectors):
    data = json.loads((vectors / "link_handshake_vectors.json").read_text())
    for case in data["replies"]:
        if isinstance(case.get("reply_b64"), str):
            yield f"link_handshake-{name_of(case['name'])}", base64.b64decode(case["reply_b64"])


def card_file(vectors):
    data = json.loads((vectors / "card_vectors.json").read_text())
    for case in data["file_cases"]:
        file = case["file"]
        yield f"card_file-{name_of(case['name'])}", dump(file) if isinstance(file, dict) else file.encode()
    for case in data["text_cases"]:
        yield f"card_text-{name_of(case['name'])}", case["text"].encode()


def shared_file(vectors):
    data = json.loads((vectors / "card_vectors.json").read_text())
    for case in data["file_cases"]:
        if isinstance(case["file"], dict):
            yield f"card_file-{name_of(case['name'])}", dump(case["file"])
    certificates = json.loads((vectors / "relay_certificate_v2_vectors.json").read_text())
    for case in certificates["cases"]:
        yield f"certificate-{name_of(case['name'])}", dump({
            "format": "pp-certificate", "version": 1, "kind": "relay-certificate", "note": case["name"],
            "certificate_b64": case["certificate_b64"]})


def link_offer(vectors):
    data = json.loads((vectors / "link_handshake_vectors.json").read_text())
    yield "offer_text", data["offer_text"].encode()
    yield "offer_text_in_words", f"scan this: {data['offer_text']} (expires soon)".encode()
    yield "offer_bytes", base64.b64decode(data["offer_b64"])


def recovery_phrase(vectors):
    data = json.loads((vectors / "recovery_seed_vectors.json").read_text())
    for case in data["cases"]:
        yield f"phrase-{name_of(case['name'])}", case["phrase"].encode()


def pay_text(vectors):
    data = json.loads((vectors / "node_relay_vectors.json").read_text())
    for case in data["payment_requests"]:
        yield f"request-{name_of(case['name'])}", case["text"].encode()
    for case in data["references"]:
        yield f"reference-{name_of(case['name'])}", case["text"].encode()
    for i, text in enumerate(data["unreadable_references"]):
        yield f"unreadable_reference-{i}", text.encode()
    request = json.loads(data["payment_requests"][0]["json"])
    for key in ("pay_to", "amount"):
        yield f"decimal-{key}", request[key].encode()


TARGETS = {
    "src/core/crypto/tests/fuzz/typed_blob": typed_blob,
    "src/core/crypto/tests/fuzz/kem_binding": kem_binding,
    "src/core/crypto/blob/tests/fuzz/blob_id": blob_id,
    "src/core/crypto/tests/fuzz/link_reply": link_reply,
    "src/core/net/tests/fuzz/relay_answers": relay_answers,
    "src/core/people/tests/fuzz/account_locker_record": account_locker_record,
    "src/core/people/tests/fuzz/card_ext": card_ext,
    "src/core/net/certificate/tests/fuzz/relay_certificate": relay_certificate,
    "src/core/net/certificate/tests/fuzz/node_relay_records": node_relay_records,
    "src/core/net/certificate/tests/fuzz/provider_receipt": provider_receipt,
    "src/core/net/tests/fuzz/relay_identity": relay_identity,
    "src/core/net/tests/fuzz/relay_link": relay_link,
    "src/core/people/tests/fuzz/account_card": account_card,
    "src/core/people/tests/fuzz/account_card_messages": account_card_messages,
    "src/core/people/tests/fuzz/relay_grant": relay_grant,
    "src/core/people/tests/fuzz/card_file": card_file,
    "src/core/people/card/tests/fuzz/shared_file": shared_file,
    "src/core/crypto/tests/fuzz/link_offer": link_offer,
    "src/core/crypto/tests/fuzz/recovery_phrase": recovery_phrase,
    "src/core/payment/codec/tests/fuzz/pay_text": pay_text,
}


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    vectors = Path(sys.argv[1])
    for folder, make in TARGETS.items():
        out = ROOT / folder
        out.mkdir(parents=True, exist_ok=True)
        for old in out.glob("vec-*"):
            old.unlink()
        count = 0
        for name, data in make(vectors):
            (out / f"vec-{name}").write_bytes(data)
            count += 1
        print(f"{folder}: {count} seeds")


if __name__ == "__main__":
    main()
