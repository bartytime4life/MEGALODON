#!/usr/bin/env python3
"""Verify one local Ollama artifact without contacting or enabling its provider."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from megalodon.model_artifact import ArtifactError, SCHEMA, observe_artifact
from megalodon.model_evidence_io import EvidenceInputError, parse_evidence_json, read_evidence_bytes


def _saved_selection(path):
    """Read an explicitly supplied modern Setup profile as untrusted evidence."""
    try:
        value = parse_evidence_json(read_evidence_bytes(path, maximum=1024))
    except EvidenceInputError:
        raise ArtifactError('SELECTION_FILE_INVALID') from None
    fields = {'schema', 'model', 'model_digest', 'compute_mode'}
    v1 = set(value) == fields and value['schema'] == 'megalodon-local-model-v1'
    v2 = (set(value) == fields | {'timeout_seconds'}
          and value['schema'] == 'megalodon-local-model-v2'
          and type(value['timeout_seconds']) is int and 1 <= value['timeout_seconds'] <= 1800)
    if (not (v1 or v2) or type(value['model']) is not str
            or value['compute_mode'] not in ('cpu', 'auto')
            or type(value['model_digest']) is not str
            or re.fullmatch(r'[a-f0-9]{64}', value['model_digest']) is None):
        raise ArtifactError('SELECTION_FILE_INVALID')
    # The existing artifact reader validates the exact, non-latest model tag
    # before opening any store or provider file. Preferences grant no authority.
    return value['model'], value['model_digest']


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--store', required=True, type=Path, help='Actual absolute OLLAMA_MODELS directory; links are refused')
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--model', help='One explicit Ollama tag, never :latest; optional namespace or registry/namespace')
    selection.add_argument('--selection-file', type=Path, help='Explicit saved Setup qwen-profile.json (v1/v2); its digest becomes the manifest comparison pin')
    parser.add_argument('--provider', type=Path, default=Path('/usr/local/bin/ollama'), help='Provider executable to hash, never execute')
    parser.add_argument('--manifest-sha256', help='Optional independently retained manifest comparison pin')
    parser.add_argument('--provider-sha256', help='Optional independently retained executable comparison pin')
    parser.add_argument('--verification-profile', choices=('standard','large-local'), default='standard',
                        help='Fixed read budget: standard 32 GiB/120 s; large-local 96 GiB/300 s')
    args = parser.parse_args(argv)
    try:
        model, manifest_pin = args.model, args.manifest_sha256
        if args.selection_file is not None:
            if manifest_pin is not None:
                raise ArtifactError('SELECTION_MANIFEST_PIN_CONFLICT')
            model, manifest_pin = _saved_selection(args.selection_file)
        value = observe_artifact(args.store, model, args.provider,
                                 manifest_pin=manifest_pin, provider_pin=args.provider_sha256,
                                 verification_profile=args.verification_profile)
    except ArtifactError as exc:
        value = {'schema': SCHEMA, 'state': 'REFUSED', 'error_code': str(exc),
                 'binding_status': 'UNBOUND', 'provider_contacted': False, 'model_started': False}
        print(json.dumps(value, sort_keys=True, separators=(',', ':')))
        return 2
    print(json.dumps(value, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
