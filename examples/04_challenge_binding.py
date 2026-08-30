"""Challenge binding: the control against the recapture attack.

    python examples/04_challenge_binding.py

The attack: generate a fake image, display it on a screen, photograph the
screen with a genuine camera. The photograph is real. The signature is
honest. The content is fabricated. Provenance alone cannot catch this,
because nothing about the provenance is false.

The control: the relying party issues a single-use nonce immediately before
capture and binds it into the signed attestation. An image produced any other
way cannot carry a fresh, unused nonce for a session the relying party opened.
"""

import secrets
from datetime import datetime, timedelta, timezone

from eif import CaptureAttestation, Device, EIFFile, KeyPair

from _support import synthetic_png, workdir


class ChallengeServer:
    """A minimal model of the relying party's side.

    Real deployments would persist this, scope nonces to a claim, and rate
    limit issuance. The security property is the same: a nonce is issued once,
    is valid briefly, and is accepted once.
    """

    TTL = timedelta(minutes=2)

    def __init__(self) -> None:
        self._open: dict[str, tuple[str, datetime]] = {}
        self._spent: set[str] = set()

    def issue(self, session_id: str) -> str:
        nonce = secrets.token_hex(16)
        self._open[nonce] = (session_id, datetime.now(timezone.utc))
        return nonce

    def redeem(self, nonce: str | None, session_id: str | None) -> tuple[bool, str]:
        if nonce is None:
            return False, "capture carried no challenge"
        if nonce in self._spent:
            return False, "challenge was already redeemed (replay)"
        if nonce not in self._open:
            return False, "challenge was not issued by this server"
        expected_session, issued_at = self._open.pop(nonce)
        self._spent.add(nonce)
        if session_id != expected_session:
            return False, f"challenge belongs to session {expected_session}"
        if datetime.now(timezone.utc) - issued_at > self.TTL:
            return False, "challenge expired"
        return True, "challenge accepted"


def capture(image: bytes, keypair: KeyPair, challenge=None, session=None) -> EIFFile:
    return EIFFile.capture(
        image,
        CaptureAttestation(
            device=Device(app_id="com.example.claims"),
            challenge=challenge,
            session_id=session,
        ),
        keypair,
    )


def main() -> None:
    out = workdir("04_challenge")
    server = ChallengeServer()
    keypair = KeyPair.generate()
    image = synthetic_png(320, 240)

    print("Case 1 — genuine capture inside a server-opened session")
    session = "claim-2026-0041"
    nonce = server.issue(session)
    good = capture(image, keypair, challenge=nonce, session=session)
    good.save(out / "genuine.eif")
    report = good.verify(expected_public_key=keypair.public_key)
    ok, reason = server.redeem(good.cab.challenge, good.cab.session_id)
    print(f"  cryptographic verification : {report['offline_valid']}")
    print(f"  challenge redemption       : {ok} — {reason}\n")

    print("Case 2 — the same file submitted a second time")
    ok, reason = server.redeem(good.cab.challenge, good.cab.session_id)
    print(f"  challenge redemption       : {ok} — {reason}\n")

    print("Case 3 — a real photograph of a screen showing a generated image")
    recaptured = capture(image, keypair)  # real camera, real key, no challenge
    report = recaptured.verify(expected_public_key=keypair.public_key)
    ok, reason = server.redeem(recaptured.cab.challenge, recaptured.cab.session_id)
    print(f"  cryptographic verification : {report['offline_valid']}  <-- still passes")
    print(f"  challenge redemption       : {ok} — {reason}\n")

    print("Case 4 — a nonce lifted from a different claim")
    other = server.issue("claim-2026-0099")
    wrong = capture(image, keypair, challenge=other, session=session)
    ok, reason = server.redeem(wrong.cab.challenge, wrong.cab.session_id)
    print(f"  challenge redemption       : {ok} — {reason}\n")

    print("Case 3 is the important one. The file is cryptographically valid and")
    print("stays valid — nothing about the capture was forged. What fails is the")
    print("challenge check, which is a policy decision the relying party makes")
    print("with information only it holds. Cryptography establishes integrity;")
    print("the challenge establishes that the capture happened inside a session")
    print("you opened. You need both.")


if __name__ == "__main__":
    main()
