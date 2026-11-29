"""Shared parsers and bounded file reading for Orion tools."""
import json
import stat
from pathlib import Path


_ORION_LIMIT = 16 * 1024 * 1024


def _orion_path(orion_path):
    orion_path = Path(orion_path)
    if not stat.S_ISREG(orion_path.stat().st_mode):
        raise ValueError('Input must be a regular file')
    return orion_path


def _orion_read(orion_path):
    with _orion_path(orion_path).open('rb') as orion_stream:
        orion_data = orion_stream.read(_ORION_LIMIT + 1)
    if len(orion_data) > _ORION_LIMIT:
        raise ValueError('Input exceeds the 16 MiB limit')
    return orion_data.decode('utf-8-sig')


def _orion_unique(orion_pairs):
    orion_object = {}
    for orion_key, orion_value in orion_pairs:
        if orion_key in orion_object:
            raise ValueError('duplicate JSON key in inventory')
        orion_object[orion_key] = orion_value
    return orion_object


def _orion_load(orion_path):
    orion_assets = json.loads(_orion_read(orion_path), object_pairs_hook=_orion_unique)
    if not isinstance(orion_assets, dict) or any(
        not orion_id.strip() or not isinstance(orion_asset, dict)
        for orion_id, orion_asset in orion_assets.items()
    ):
        raise ValueError('Expected a JSON object mapping nonempty asset IDs to objects')
    return orion_assets


def _orion_string(orion_value):
    if not isinstance(orion_value, str) or not orion_value.strip():
        raise ValueError('Expected a nonempty string in a required field')
    return orion_value.strip()
