"""Encode and restore bounded signing history for one pairing."""

from itertools import chain, islice

ANSWERED = "answered"
BROADCAST_APPROVED = "broadcast_approved"
CANCELLED = "cancelled"
_TRANSACTION_REQUEST = "sign_transaction_request"


def encode_sign_outcomes(answered, cancelled, broadcast_approvals, saved_limit):
    recent_answers = (
        (sequence, ANSWERED, *identity)
        for sequence, identity in reversed(answered.items())
        if identity is not None
    )
    # Cancellation after an answer takes priority over an unsolicited cancel.
    cancelled_after_answer = (
        sequence
        for sequence, identity in reversed(answered.items())
        if identity is None
    )
    recent_cancels = chain(cancelled_after_answer, reversed(cancelled))
    outcomes = list(islice(recent_answers, saved_limit))
    outcomes.reverse()
    outcomes.extend(
        (sequence, CANCELLED, None, None)
        for sequence in reversed(list(islice(recent_cancels, saved_limit)))
    )
    # Cancelled approvals retain their broadcast slot and cannot be displaced
    # by ordinary cancellations.
    outcomes.extend(
        (
            (sequence, CANCELLED, _TRANSACTION_REQUEST, None)
            if identity is None
            else (sequence, BROADCAST_APPROVED, *identity)
        )
        for sequence, identity in broadcast_approvals.items()
    )
    return outcomes


def decode_sign_outcomes(rows, request_kinds, saved_limit, broadcast_limit):
    answered, cancelled, broadcast_approvals = {}, {}, {}
    if not isinstance(rows, (list, tuple)):
        return answered, cancelled, broadcast_approvals
    for entry in rows[-(2 * saved_limit + broadcast_limit) :]:
        if not isinstance(entry, (tuple, list)) or len(entry) != 4:
            continue
        sequence, status, kind, digest = entry
        if not isinstance(sequence, int) or isinstance(sequence, bool):
            continue
        if status == CANCELLED:
            if kind == _TRANSACTION_REQUEST and digest is None:
                if len(broadcast_approvals) < broadcast_limit:
                    broadcast_approvals[sequence] = None
            elif len(cancelled) < saved_limit:
                cancelled[sequence] = status
        elif (
            isinstance(kind, str)
            and kind in request_kinds
            and isinstance(digest, str)
            and len(digest) == 64
        ):
            if status == ANSWERED and len(answered) < saved_limit:
                answered[sequence] = (kind, digest)
            elif (
                status == BROADCAST_APPROVED
                and kind == _TRANSACTION_REQUEST
                and len(broadcast_approvals) < broadcast_limit
            ):
                broadcast_approvals[sequence] = (kind, digest)
    return answered, cancelled, broadcast_approvals
