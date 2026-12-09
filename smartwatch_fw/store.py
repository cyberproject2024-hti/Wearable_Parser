"""Compatibility facade for the historic local case-storage API."""
from __future__ import annotations

import os
from pathlib import Path

from .casestore import CaseStore, legacy_cases_dir, new_case_id

DATA_DIR = Path(os.environ.get("SWF_DATA_DIR", "swf_data"))
CASES = legacy_cases_dir()


def _store() -> CaseStore:
    return CaseStore(CASES)


def save(case, S, F, outcome, meta, html):
    return _store().save(case, S, F, outcome, meta, html)


def list_cases():
    return _store().list()


def list_all_cases():
    return _store().list_all()


def delete_case(case_id):
    return _store().delete_case(case_id)


def purge_expired(now=None):
    return _store().purge_expired(now)


def load(case_id):
    return _store().load(case_id)


def bundle(case_id):
    return _store().bundle(case_id)


def bundle_to_path(case_id, destination):
    return _store().bundle_to_path(case_id, destination)


def custody(case_id):
    return _store().custody(case_id)


def verify(case_id):
    return _store().verify(case_id)


def verify_chain(case_id):
    return _store().verify_chain(case_id)


def anchor(case_id, backend=None):
    return _store().anchor(case_id, backend)


def verify_anchor(case_id, backend=None):
    return _store().verify_anchor(case_id, backend)
